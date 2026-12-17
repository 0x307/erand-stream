//! Bounded in-process archive storage. Applications verify the opaque artifacts they import.

use sha3::{Digest, Sha3_512};
use witan_store::{Checkpoint, Store, Writes};

#[cfg(feature = "tls-interop")]
pub mod tls;
pub mod wire;

pub type Id = [u8; 64];

pub const MAX_RANGE_RECORDS: usize = 8;
pub const MAX_RECORD_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const CHUNK_BYTES: usize = 256 * 1024;
pub const DEFAULT_ARCHIVE_CAPACITY: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub network: [u8; 32],
    pub genesis: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRef {
    pub height: u64,
    pub id: Id,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub block: BlockRef,
    pub parent: Id,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub scope: Scope,
    pub checkpoint: BlockRef,
    pub size: usize,
    pub chunk_hashes: Vec<Id>,
}

impl SnapshotManifest {
    pub fn verify_chunk(&self, index: usize, chunk: &[u8]) -> Result<(), Error> {
        if self.size == 0
            || self.size > MAX_SNAPSHOT_BYTES
            || self.chunk_hashes.len() != self.size.div_ceil(CHUNK_BYTES)
            || index >= self.chunk_hashes.len()
        {
            return Err(Error::InvalidChunk);
        }
        let expected = (self.size - index * CHUNK_BYTES).min(CHUNK_BYTES);
        if chunk.len() != expected || chunk_hash(chunk) != self.chunk_hashes[index] {
            return Err(Error::InvalidChunk);
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("invalid archive protocol frame or closed session")]
    Protocol,
    #[error("archive session denied")]
    Denied,
    #[error(transparent)]
    Storage(#[from] witan_store::Error),
    #[error("archive has not been initialized")]
    Uninitialized,
    #[error("archive metadata or records are malformed")]
    Format,
    #[error("archive network or genesis differs from the requested scope")]
    Scope,
    #[error("the object or request exceeds the local archive limits")]
    Limit,
    #[error("expected the next block at height {expected}, found {actual}")]
    Gap { expected: u64, actual: u64 },
    #[error("the object conflicts with retained history")]
    Conflict,
    #[error("the requested checkpoint or artifact is unavailable")]
    Unavailable,
    #[error("snapshot chunk is missing, malformed or differs from the manifest")]
    InvalidChunk,
}

/// Read port for a bounded archive. A successful read conveys availability, with application
/// verification left to the recovery caller.
pub trait Source {
    fn scope(&self) -> Scope;
    fn range(&mut self, first: u64, limit: usize) -> Result<Vec<Record>, Error>;
    fn manifest(&mut self, checkpoint: BlockRef) -> Result<SnapshotManifest, Error>;
    fn chunk(&mut self, checkpoint: BlockRef, index: usize) -> Result<Vec<u8>, Error>;
}

pub struct Archive<S> {
    store: S,
    scope: Scope,
    capacity_bytes: u64,
}

struct Head {
    height: u64,
    id: Id,
    used: u64,
}

impl<S: Store> Archive<S> {
    pub fn initialize(mut store: S, scope: Scope) -> Result<Self, Error> {
        let head = Head {
            height: 0,
            id: scope.genesis,
            used: 0,
        };
        store.initialize(&Checkpoint {
            revision: 0,
            metadata: head.encode(scope),
            records: Default::default(),
        })?;
        Ok(Self {
            store,
            scope,
            capacity_bytes: DEFAULT_ARCHIVE_CAPACITY,
        })
    }

    pub fn open(store: S, scope: Scope) -> Result<Self, Error> {
        Self::open_with_capacity(store, scope, DEFAULT_ARCHIVE_CAPACITY)
    }

    /// Open an archive with an operator-configured storage capacity limit (lifting the 64 MiB default).
    pub fn open_with_capacity(store: S, scope: Scope, capacity_bytes: u64) -> Result<Self, Error> {
        if capacity_bytes == 0 {
            return Err(Error::Limit);
        }
        let mut archive = Self {
            store,
            scope,
            capacity_bytes,
        };
        archive.read()?;
        Ok(archive)
    }

    /// Configure the archive's storage capacity ceiling in bytes (must be >= currently used bytes).
    pub fn with_capacity_bytes(mut self, capacity_bytes: u64) -> Result<Self, Error> {
        if capacity_bytes == 0 {
            return Err(Error::Limit);
        }
        let (_, head) = self.read()?;
        if head.used > capacity_bytes {
            return Err(Error::Limit);
        }
        self.capacity_bytes = capacity_bytes;
        Ok(self)
    }

    pub fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    /// Append at the next height, or acknowledge an exact retry at a retained height.
    pub fn append(&mut self, record: &Record) -> Result<(), Error> {
        if record.block.height == 0
            || record.payload.is_empty()
            || record.payload.len() > MAX_RECORD_BYTES
        {
            return Err(Error::Limit);
        }
        let (view, head) = self.read()?;
        let key = key(b'B', record.block.height);
        let value = [
            &record.block.id[..],
            &record.parent[..],
            record.payload.as_slice(),
        ]
        .concat();
        if record.block.height <= head.height {
            return match view.records.get(&key) {
                Some(existing) if *existing == value => Ok(()),
                Some(_) => Err(Error::Conflict),
                None => Err(Error::Format),
            };
        }
        let expected = head.height.checked_add(1).ok_or(Error::Limit)?;
        if record.block.height != expected {
            return Err(Error::Gap {
                expected,
                actual: record.block.height,
            });
        }
        if record.parent != head.id || view.records.contains_key(&key) {
            return Err(Error::Conflict);
        }

        let next = Head {
            height: expected,
            id: record.block.id,
            used: reserve(head.used, value.len(), self.capacity_bytes)?,
        };
        self.store.commit(
            view.revision,
            &next.encode(self.scope),
            &Writes::from([(key, Some(value))]),
        )?;
        Ok(())
    }

    /// Store bytes for a checkpoint already present in this archive's history.
    pub fn put_snapshot(&mut self, checkpoint: BlockRef, bytes: &[u8]) -> Result<(), Error> {
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(Error::Limit);
        }
        let (view, mut head) = self.read()?;
        self.check_checkpoint(&view, &head, checkpoint)?;
        let key = key(b'S', checkpoint.height);
        if let Some(existing) = view.records.get(&key) {
            return if existing == bytes {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        head.used = reserve(head.used, bytes.len(), self.capacity_bytes)?;
        self.store.commit(
            view.revision,
            &head.encode(self.scope),
            &Writes::from([(key, Some(bytes.to_vec()))]),
        )?;
        Ok(())
    }

    fn read(&mut self) -> Result<(Checkpoint, Head), Error> {
        let view = self.store.read()?.ok_or(Error::Uninitialized)?;
        let head = Head::decode(&view.metadata, self.scope, self.capacity_bytes)?;
        Ok((view, head))
    }

    fn check_checkpoint(
        &self,
        view: &Checkpoint,
        head: &Head,
        checkpoint: BlockRef,
    ) -> Result<(), Error> {
        if checkpoint.height > head.height {
            return Err(Error::Unavailable);
        }
        let id = if checkpoint.height == 0 {
            self.scope.genesis
        } else {
            read_record(view, checkpoint.height)?.block.id
        };
        if id != checkpoint.id {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn snapshot(&mut self, checkpoint: BlockRef) -> Result<Vec<u8>, Error> {
        let (mut view, head) = self.read()?;
        self.check_checkpoint(&view, &head, checkpoint)?;
        let bytes = view
            .records
            .remove(&key(b'S', checkpoint.height))
            .ok_or(Error::Unavailable)?;
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(Error::Format);
        }
        Ok(bytes)
    }
}

impl<S: Store> Source for Archive<S> {
    fn scope(&self) -> Scope {
        self.scope
    }

    fn range(&mut self, first: u64, limit: usize) -> Result<Vec<Record>, Error> {
        if first == 0 || !(1..=MAX_RANGE_RECORDS).contains(&limit) {
            return Err(Error::Limit);
        }
        let (view, head) = self.read()?;
        let end = first.saturating_add((limit - 1) as u64).min(head.height);
        (first..=end)
            .map(|height| read_record(&view, height))
            .collect()
    }

    fn manifest(&mut self, checkpoint: BlockRef) -> Result<SnapshotManifest, Error> {
        let bytes = self.snapshot(checkpoint)?;
        Ok(SnapshotManifest {
            scope: self.scope,
            checkpoint,
            size: bytes.len(),
            chunk_hashes: bytes.chunks(CHUNK_BYTES).map(chunk_hash).collect(),
        })
    }

    fn chunk(&mut self, checkpoint: BlockRef, index: usize) -> Result<Vec<u8>, Error> {
        let bytes = self.snapshot(checkpoint)?;
        bytes
            .chunks(CHUNK_BYTES)
            .nth(index)
            .map(<[u8]>::to_vec)
            .ok_or(Error::InvalidChunk)
    }
}

impl Head {
    fn encode(&self, scope: Scope) -> Vec<u8> {
        [
            b"AETHEL_ARCHIVE_V1".as_slice(),
            &scope.network,
            &scope.genesis,
            &self.height.to_be_bytes(),
            &self.id,
            &self.used.to_be_bytes(),
        ]
        .concat()
    }

    fn decode(bytes: &[u8], scope: Scope, capacity_bytes: u64) -> Result<Self, Error> {
        let fields = bytes
            .strip_prefix(b"AETHEL_ARCHIVE_V1")
            .ok_or(Error::Format)?;
        let [network, genesis, height, id, used] = [
            fields.get(..32),
            fields.get(32..96),
            fields.get(96..104),
            fields.get(104..168),
            fields.get(168..176),
        ];
        if fields.len() != 176 {
            return Err(Error::Format);
        }
        if network != Some(scope.network.as_slice()) || genesis != Some(scope.genesis.as_slice()) {
            return Err(Error::Scope);
        }
        let head = Self {
            height: u64::from_be_bytes(fixed(height)?),
            id: fixed(id)?,
            used: u64::from_be_bytes(fixed(used)?),
        };
        if head.used > capacity_bytes || (head.height == 0 && head.id != scope.genesis) {
            return Err(Error::Format);
        }
        Ok(head)
    }
}

fn fixed<const N: usize>(bytes: Option<&[u8]>) -> Result<[u8; N], Error> {
    bytes
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Format)
}

fn reserve(used: u64, bytes: usize, capacity_bytes: u64) -> Result<u64, Error> {
    used.checked_add(bytes as u64)
        .filter(|total| *total <= capacity_bytes)
        .ok_or(Error::Limit)
}

fn key(kind: u8, height: u64) -> Vec<u8> {
    [&[kind], height.to_be_bytes().as_slice()].concat()
}

fn read_record(view: &Checkpoint, height: u64) -> Result<Record, Error> {
    let value = view.records.get(&key(b'B', height)).ok_or(Error::Format)?;
    let payload = value
        .get(128..)
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= MAX_RECORD_BYTES)
        .ok_or(Error::Format)?;
    Ok(Record {
        block: BlockRef {
            height,
            id: fixed(value.get(..64))?,
        },
        parent: fixed(value.get(64..128))?,
        payload: payload.to_vec(),
    })
}

fn chunk_hash(bytes: &[u8]) -> Id {
    let mut hash = Sha3_512::new();
    hash.update(b"AETHEL_ARCHIVE_CHUNK_V1\0");
    hash.update(bytes);
    hash.finalize().into()
}
