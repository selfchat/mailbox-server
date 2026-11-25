//! Files on disk, encrypted by the vault. See [`crate::vault`].
//!
//! Layout: a 24-byte nonce, then the contents XORed with the vault's
//! keystream. Reading from any offset needs no other state.

use std::path::{Path, PathBuf};

use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::vault::{FileCipher, Vault, FILE_HEADER};
use crate::Result;

/// Writes an encrypted file in order. Call [`Self::finish`] to keep it.
pub struct SealedWriter {
    file: tokio::fs::File,
    cipher: FileCipher,
    pub path: PathBuf,
}

impl SealedWriter {
    pub async fn create(vault: &Vault, path: PathBuf) -> Result<Self> {
        if let Some(dir) = path.parent() {
            tokio::fs::create_dir_all(dir).await?;
        }
        let nonce: [u8; 24] = rand::random();
        let mut file = tokio::fs::File::create(&path).await?;
        file.write_all(&nonce).await?;
        Ok(Self { file, cipher: vault.file_cipher(&nonce, 0), path })
    }

    pub async fn write(&mut self, chunk: &[u8]) -> Result<()> {
        let mut buf = chunk.to_vec();
        self.cipher.apply(&mut buf);
        self.file.write_all(&buf).await?;
        Ok(())
    }

    pub async fn finish(mut self) -> Result<PathBuf> {
        self.file.flush().await?;
        self.file.sync_all().await?;
        Ok(self.path)
    }
}

/// Writes `bytes` as an encrypted file, replacing `path` only once it's all
/// on disk.
pub async fn write_sealed(vault: &Vault, path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    let mut w = SealedWriter::create(vault, tmp.clone()).await?;
    w.write(bytes).await?;
    w.finish().await?;
    tokio::fs::rename(&tmp, path).await?;
    Ok(())
}

/// Reads an encrypted file from `offset` of its contents.
pub struct SealedReader {
    file: tokio::fs::File,
    cipher: FileCipher,
}

impl SealedReader {
    pub async fn open(vault: &Vault, path: &Path, offset: u64) -> Result<Self> {
        let mut file = tokio::fs::File::open(path).await?;
        let mut nonce = [0u8; 24];
        file.read_exact(&mut nonce).await?;
        file.seek(std::io::SeekFrom::Start(FILE_HEADER + offset)).await?;
        Ok(Self { file, cipher: vault.file_cipher(&nonce, offset) })
    }

    /// Up to `max` bytes; empty at the end.
    pub async fn read(&mut self, max: usize) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(max.min(1 << 20));
        (&mut self.file).take(max as u64).read_to_end(&mut buf).await?;
        self.cipher.apply(&mut buf);
        Ok(buf)
    }
}

/// Up to `max` bytes of an encrypted file from `offset`.
pub async fn read_sealed_at(vault: &Vault, path: &Path, offset: u64, max: usize) -> Result<Vec<u8>> {
    SealedReader::open(vault, path, offset).await?.read(max).await
}

pub async fn remove_if_exists(path: &Path) -> Result<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}
