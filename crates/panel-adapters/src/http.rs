use anyhow::{Result, ensure};
use reqwest::Response;

const MAX_BODY: usize = 16 * 1024 * 1024;
pub(crate) const INLINE_DECODE_LIMIT: usize = 256 * 1024;

pub(crate) async fn read_body(mut response: Response) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        ensure!(
            data.len() + chunk.len() <= MAX_BODY,
            "panel response too large"
        );
        data.extend(chunk);
    }
    Ok(data)
}
