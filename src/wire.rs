//! Prototype recovery framing over a caller-established, authenticated session.
//!
//! The I/O provider supplies peer authentication, encryption, deadlines and session teardown.

use std::io::{self, Read, Write};

use crate::{
    BlockRef, CHUNK_BYTES, Error, MAX_RANGE_RECORDS, MAX_RECORD_BYTES, MAX_SNAPSHOT_BYTES, Record,
    Scope, SnapshotManifest, Source,
};

const MAGIC: &[u8; 4] = b"AST1";
const HEADER: usize = 17;
const REQUEST_MAX: usize = 171;
const SUCCESS: u8 = 0;
const DENIED: u8 = 1;
const UNAVAILABLE: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    Range { first: u64, limit: u8 },
    Manifest(BlockRef),
    Chunk { checkpoint: BlockRef, index: u16 },
}

impl Query {
    fn encode(self, scope: Scope) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut bytes = Vec::with_capacity(REQUEST_MAX);
        bytes.extend(scope.network);
        bytes.extend(scope.genesis);
        match self {
            Self::Range { first, limit } => {
                bytes.push(1);
                bytes.extend(first.to_be_bytes());
                bytes.push(limit);
            }
            Self::Manifest(checkpoint) => {
                bytes.push(2);
                write_reference(&mut bytes, checkpoint);
            }
            Self::Chunk { checkpoint, index } => {
                bytes.push(3);
                write_reference(&mut bytes, checkpoint);
                bytes.extend(index.to_be_bytes());
            }
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<(Scope, Self), Error> {
        let mut reader = Fields(bytes);
        let scope = Scope {
            network: reader.fixed()?,
            genesis: reader.fixed()?,
        };
        let query = match reader.fixed::<1>()?[0] {
            1 => Self::Range {
                first: u64::from_be_bytes(reader.fixed()?),
                limit: reader.fixed::<1>()?[0],
            },
            2 => Self::Manifest(reader.reference()?),
            3 => Self::Chunk {
                checkpoint: reader.reference()?,
                index: u16::from_be_bytes(reader.fixed()?),
            },
            _ => return Err(Error::Protocol),
        };
        reader.finish()?;
        query.validate()?;
        Ok((scope, query))
    }

    fn validate(self) -> Result<(), Error> {
        match self {
            Self::Range { first, limit }
                if first == 0 || !(1..=MAX_RANGE_RECORDS).contains(&usize::from(limit)) =>
            {
                Err(Error::Limit)
            }
            Self::Chunk { index, .. }
                if usize::from(index) >= MAX_SNAPSHOT_BYTES.div_ceil(CHUNK_BYTES) =>
            {
                Err(Error::Limit)
            }
            _ => Ok(()),
        }
    }

    fn response_budget(self) -> usize {
        match self {
            Self::Range { limit, .. } => {
                1 + usize::from(limit) * (8 + 64 + 64 + 4 + MAX_RECORD_BYTES)
            }
            Self::Manifest(_) => 4 + MAX_SNAPSHOT_BYTES.div_ceil(CHUNK_BYTES) * 64,
            Self::Chunk { .. } => CHUNK_BYTES,
        }
    }
}

/// A request/response client. After a framing or I/O failure use a new session.
pub struct WireSource<I> {
    io: I,
    scope: Scope,
    sequence: Option<u64>,
}

impl<I: Read + Write> WireSource<I> {
    pub fn new(io: I, scope: Scope) -> Self {
        Self {
            io,
            scope,
            sequence: Some(1),
        }
    }

    fn query<T>(
        &mut self,
        query: Query,
        decode: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let request = query.encode(self.scope)?;
        let id = self.sequence.take().ok_or(Error::Protocol)?;
        write_frame(&mut self.io, id, SUCCESS, &request)?;
        let response = read_frame(&mut self.io, request.len() + query.response_budget())?
            .ok_or(Error::Protocol)?;
        if response.id != id {
            return Err(Error::Protocol);
        }
        let body = response
            .bytes
            .strip_prefix(request.as_slice())
            .ok_or(Error::Protocol)?;
        match (response.status, body.is_empty()) {
            (SUCCESS, _) => {
                let value = decode(body)?;
                self.sequence = id.checked_add(1);
                Ok(value)
            }
            (DENIED, true) => Err(Error::Denied),
            (UNAVAILABLE, true) => {
                self.sequence = id.checked_add(1);
                Err(Error::Unavailable)
            }
            _ => Err(Error::Protocol),
        }
    }
}

impl<I: Read + Write> Source for WireSource<I> {
    fn scope(&self) -> Scope {
        self.scope
    }

    fn range(&mut self, first: u64, limit: usize) -> Result<Vec<Record>, Error> {
        let limit = u8::try_from(limit).map_err(|_| Error::Limit)?;
        self.query(Query::Range { first, limit }, |body| {
            decode_range(body, first, limit)
        })
    }

    fn manifest(&mut self, checkpoint: BlockRef) -> Result<SnapshotManifest, Error> {
        let scope = self.scope;
        self.query(Query::Manifest(checkpoint), |body| {
            decode_manifest(body, scope, checkpoint)
        })
    }

    fn chunk(&mut self, checkpoint: BlockRef, index: usize) -> Result<Vec<u8>, Error> {
        let index = u16::try_from(index).map_err(|_| Error::Limit)?;
        self.query(Query::Chunk { checkpoint, index }, |bytes| {
            check_chunk_length(bytes)?;
            Ok(bytes.to_vec())
        })
    }
}

/// Serve one established session. Check the live authorization policy before a read and again
/// before sending its result. A denial or malformed frame ends this protocol session.
pub fn serve(
    mut io: impl Read + Write,
    source: &mut dyn Source,
    mut authorize: impl FnMut(Scope, Query) -> bool,
) -> Result<(), Error> {
    let mut expected = 1u64;
    while let Some(frame) = read_frame(&mut io, REQUEST_MAX)? {
        if frame.id != expected || frame.status != SUCCESS {
            return Err(Error::Protocol);
        }
        let (scope, query) = Query::decode(&frame.bytes)?;
        if scope != source.scope() || !authorize(scope, query) {
            write_frame(&mut io, frame.id, DENIED, &frame.bytes)?;
            return Ok(());
        }

        let result = dispatch(source, query);
        if !authorize(scope, query) {
            write_frame(&mut io, frame.id, DENIED, &frame.bytes)?;
            return Ok(());
        }
        match result {
            Ok(payload) => {
                let response = [frame.bytes.as_slice(), &payload].concat();
                write_frame(&mut io, frame.id, SUCCESS, &response)?;
            }
            Err(_) => write_frame(&mut io, frame.id, UNAVAILABLE, &frame.bytes)?,
        }
        expected = expected.checked_add(1).ok_or(Error::Protocol)?;
    }
    Ok(())
}

fn dispatch(source: &mut dyn Source, query: Query) -> Result<Vec<u8>, Error> {
    match query {
        Query::Range { first, limit } => {
            encode_range(source.range(first, usize::from(limit))?, first, limit)
        }
        Query::Manifest(checkpoint) => {
            let manifest = source.manifest(checkpoint)?;
            if manifest.scope != source.scope() || manifest.checkpoint != checkpoint {
                return Err(Error::Protocol);
            }
            validate_manifest(manifest.size, manifest.chunk_hashes.len())?;
            let mut bytes = (manifest.size as u32).to_be_bytes().to_vec();
            bytes.extend(manifest.chunk_hashes.into_iter().flatten());
            Ok(bytes)
        }
        Query::Chunk { checkpoint, index } => {
            let bytes = source.chunk(checkpoint, usize::from(index))?;
            check_chunk_length(&bytes)?;
            Ok(bytes)
        }
    }
}

fn encode_range(records: Vec<Record>, first: u64, limit: u8) -> Result<Vec<u8>, Error> {
    if records.len() > usize::from(limit) {
        return Err(Error::Limit);
    }
    let mut bytes = vec![records.len() as u8];
    for (offset, record) in records.into_iter().enumerate() {
        check_record(first, offset, &record)?;
        write_reference(&mut bytes, record.block);
        bytes.extend(record.parent);
        bytes.extend((record.payload.len() as u32).to_be_bytes());
        bytes.extend(record.payload);
    }
    Ok(bytes)
}

fn decode_range(bytes: &[u8], first: u64, limit: u8) -> Result<Vec<Record>, Error> {
    let mut reader = Fields(bytes);
    let count = reader.fixed::<1>()?[0];
    if count > limit {
        return Err(Error::Limit);
    }
    let mut records = Vec::with_capacity(usize::from(count));
    for offset in 0..usize::from(count) {
        let block = reader.reference()?;
        let parent = reader.fixed()?;
        let len = u32::from_be_bytes(reader.fixed()?) as usize;
        if !(1..=MAX_RECORD_BYTES).contains(&len) {
            return Err(Error::Limit);
        }
        let record = Record {
            block,
            parent,
            payload: reader.take(len)?.to_vec(),
        };
        check_record(first, offset, &record)?;
        records.push(record);
    }
    reader.finish()?;
    Ok(records)
}

fn check_record(first: u64, offset: usize, record: &Record) -> Result<(), Error> {
    if first.checked_add(offset as u64) != Some(record.block.height) {
        return Err(Error::Protocol);
    }
    if !(1..=MAX_RECORD_BYTES).contains(&record.payload.len()) {
        return Err(Error::Limit);
    }
    Ok(())
}

fn decode_manifest(
    bytes: &[u8],
    scope: Scope,
    checkpoint: BlockRef,
) -> Result<SnapshotManifest, Error> {
    let mut reader = Fields(bytes);
    let size = u32::from_be_bytes(reader.fixed()?) as usize;
    let count = size.div_ceil(CHUNK_BYTES);
    validate_manifest(size, count)?;
    let chunk_hashes = (0..count)
        .map(|_| reader.fixed())
        .collect::<Result<_, _>>()?;
    reader.finish()?;
    Ok(SnapshotManifest {
        scope,
        checkpoint,
        size,
        chunk_hashes,
    })
}

fn validate_manifest(size: usize, count: usize) -> Result<(), Error> {
    if !(1..=MAX_SNAPSHOT_BYTES).contains(&size) || count != size.div_ceil(CHUNK_BYTES) {
        return Err(Error::Limit);
    }
    Ok(())
}

fn check_chunk_length(bytes: &[u8]) -> Result<(), Error> {
    if !(1..=CHUNK_BYTES).contains(&bytes.len()) {
        return Err(Error::Limit);
    }
    Ok(())
}

fn write_reference(bytes: &mut Vec<u8>, reference: BlockRef) {
    bytes.extend(reference.height.to_be_bytes());
    bytes.extend(reference.id);
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (value, rest) = self.0.split_at_checked(len).ok_or(Error::Protocol)?;
        self.0 = rest;
        Ok(value)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Protocol)
    }

    fn reference(&mut self) -> Result<BlockRef, Error> {
        Ok(BlockRef {
            height: u64::from_be_bytes(self.fixed()?),
            id: self.fixed()?,
        })
    }

    fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Protocol)
        }
    }
}

struct Frame {
    status: u8,
    id: u64,
    bytes: Vec<u8>,
}

fn read_frame(reader: &mut impl Read, limit: usize) -> Result<Option<Frame>, Error> {
    let mut header = [0; HEADER];
    match reader.read_exact(&mut header[..1]) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    reader.read_exact(&mut header[1..])?;
    let mut fields = Fields(&header);
    if &fields.fixed::<4>()? != MAGIC {
        return Err(Error::Protocol);
    }
    let status = fields.fixed::<1>()?[0];
    let id = u64::from_be_bytes(fields.fixed()?);
    let len = u32::from_be_bytes(fields.fixed()?) as usize;
    if len > limit {
        return Err(Error::Limit);
    }
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    Ok(Some(Frame { status, id, bytes }))
}

fn write_frame(writer: &mut impl Write, id: u64, status: u8, bytes: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(bytes.len()).map_err(|_| Error::Limit)?;
    let mut header = [0; HEADER];
    header[..4].copy_from_slice(MAGIC);
    header[4] = status;
    header[5..13].copy_from_slice(&id.to_be_bytes());
    header[13..].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header)?;
    writer.write_all(bytes)?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    const SCOPE: Scope = Scope {
        network: [1; 32],
        genesis: [2; 64],
    };

    #[test]
    fn range_request_matches_v1_golden_frame() {
        let query = Query::Range { first: 3, limit: 2 };
        let request = query.encode(SCOPE).unwrap();
        let mut frame = Vec::new();
        write_frame(&mut frame, 1, SUCCESS, &request).unwrap();
        let mut expected = b"AST1".to_vec();
        expected.extend([0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 106]);
        expected.extend([1; 32]);
        expected.extend([2; 64]);
        expected.extend([1, 0, 0, 0, 0, 0, 0, 0, 3, 2]);
        assert_eq!(frame, expected);

        let frame = read_frame(&mut Cursor::new(expected), REQUEST_MAX)
            .unwrap()
            .unwrap();
        assert_eq!(frame.id, 1);
        assert_eq!(Query::decode(&frame.bytes).unwrap(), (SCOPE, query));
    }

    #[test]
    fn frame_limit_rejects_oversize_without_reading_the_payload() {
        let mut frame = Vec::new();
        write_frame(&mut frame, 1, SUCCESS, &[0; REQUEST_MAX + 1]).unwrap();
        let mut io = Cursor::new(frame);
        assert!(matches!(
            read_frame(&mut io, REQUEST_MAX),
            Err(Error::Limit)
        ));
        assert_eq!(io.position(), HEADER as u64);
    }

    struct Exchange {
        reply: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl Read for Exchange {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reply.read(buf)
        }
    }

    impl Write for Exchange {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.sent.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn client_rejects_wrong_id_or_request_echo_and_closes_protocol() {
        for (id, first) in [(2, 3), (1, 4)] {
            let mut response = Query::Range { first, limit: 2 }.encode(SCOPE).unwrap();
            response.push(0); // An otherwise valid empty range.
            let mut bytes = Vec::new();
            write_frame(&mut bytes, id, SUCCESS, &response).unwrap();
            let io = Exchange {
                reply: Cursor::new(bytes),
                sent: Vec::new(),
            };
            let mut client = WireSource::new(io, SCOPE);
            assert!(matches!(client.range(3, 2), Err(Error::Protocol)));
            let written = client.io.sent.len();
            assert!(matches!(client.range(3, 2), Err(Error::Protocol)));
            assert_eq!(client.io.sent.len(), written);
        }
    }

    #[test]
    fn server_checks_authorization_again_before_releasing_a_response() {
        let mut archive =
            crate::Archive::initialize(witan_store::MemoryStore::default(), SCOPE).unwrap();
        let query = Query::Range { first: 1, limit: 1 };
        let request = query.encode(SCOPE).unwrap();
        let mut incoming = Vec::new();
        write_frame(&mut incoming, 1, SUCCESS, &request).unwrap();
        write_frame(&mut incoming, 2, SUCCESS, &request).unwrap();
        let consumed = HEADER + request.len();
        let mut io = Exchange {
            reply: Cursor::new(incoming),
            sent: Vec::new(),
        };
        let mut approvals = [true, false].into_iter();
        serve(&mut io, &mut archive, |scope, seen| {
            assert_eq!((scope, seen), (SCOPE, query));
            approvals.next().expect("the denial ends the session")
        })
        .unwrap();
        assert_eq!(io.reply.position(), consumed as u64);

        let mut output = Cursor::new(io.sent);
        let denial = read_frame(&mut output, REQUEST_MAX).unwrap().unwrap();
        assert_eq!(
            (denial.status, denial.id, denial.bytes),
            (DENIED, 1, request)
        );
        assert!(read_frame(&mut output, REQUEST_MAX).unwrap().is_none());
    }
}
