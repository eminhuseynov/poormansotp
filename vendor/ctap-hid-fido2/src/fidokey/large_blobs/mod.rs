pub mod large_blobs_command;
pub mod large_blobs_params;
pub mod large_blobs_response;
use super::FidoKeyHid;
use crate::{ctapdef, ctaphid, util_ciborium};
use crate::util_ciborium::ToValue;
use anyhow::{anyhow, Result};
use large_blobs_params::LargeBlobData;

/// maxFragmentLength = maxMsgSize - 64 (CTAP 2.1 §6.10.1); 1024 if the key does not say.
const DEFAULT_MAX_MSG_SIZE: usize = 1024;

impl FidoKeyHid {
    pub fn get_large_blob(&self) -> Result<LargeBlobData> {
        let offset = 0; // TODO
        let read_bytes = 1024; // TODO
        self.large_blobs(None, offset, Some(read_bytes), None)
    }

    pub fn write_large_blob(
        &self,
        pin: Option<&str>,
        write_datas: Vec<u8>,
    ) -> Result<LargeBlobData> {
        let offset = 0; // TODO
        self.large_blobs(pin, offset, None, Some(write_datas))
    }

    /// poormans-otp patch: read the WHOLE serialized large-blob array (including its
    /// trailing 16-byte hash) in maxFragmentLength-sized pieces.
    pub fn read_large_blob_array(&self) -> Result<Vec<u8>> {
        let frag = self.max_fragment_length()?;
        let mut out = Vec::new();
        loop {
            let map = vec![
                (0x01.to_value(), (frag as u32).to_value()),
                (0x03.to_value(), (out.len() as u32).to_value()),
            ];
            let payload = super::common::to_payload(map, ctapdef::AUTHENTICATOR_LARGEBLOBS)?;
            let resp = ctaphid::ctaphid_cbor(self, &payload)?;
            let chunk = parse_config(&resp)?;
            let n = chunk.len();
            out.extend_from_slice(&chunk);
            if n < frag {
                return Ok(out);
            }
        }
    }

    /// poormans-otp patch: write a complete serialized array. `array` is the CBOR
    /// array WITHOUT its hash; the 16-byte truncated SHA-256 is appended here.
    /// Sent in fragments, each authorised with a single lbw-permission token.
    pub fn write_large_blob_array(&self, pin: &str, array: &[u8]) -> Result<()> {
        let frag = self.max_fragment_length()?;
        let mut full = array.to_vec();
        let hash = crate::crypto::digest::digest(&crate::crypto::digest::SHA256, array);
        full.extend_from_slice(&hash.as_ref()[..16]);

        let token = self
            .get_pinuv_auth_token_with_permission(pin, super::pin::Permission::LargeBlobWrite)?;
        let mut offset = 0usize;
        while offset < full.len() {
            let end = (offset + frag).min(full.len());
            let payload = large_blobs_command::create_fragment_payload(
                &token,
                offset as u32,
                &full[offset..end],
                (offset == 0).then_some(full.len() as u32),
                self.pin_protocol_version,
            )?;
            ctaphid::ctaphid_cbor(self, &payload)?;
            offset = end;
        }
        Ok(())
    }

    fn max_fragment_length(&self) -> Result<usize> {
        let info = self.get_info()?;
        let max_msg = if info.max_msg_size > 0 {
            info.max_msg_size as usize
        } else {
            DEFAULT_MAX_MSG_SIZE
        };
        max_msg
            .checked_sub(64)
            .filter(|n| *n > 0)
            .ok_or_else(|| anyhow!("authenticator reports maxMsgSize {max_msg}, too small"))
    }

    fn large_blobs(
        &self,
        pin: Option<&str>,
        offset: u32,
        get: Option<u32>,
        set: Option<Vec<u8>>,
    ) -> Result<LargeBlobData> {
        // get pintoken
        let pin_token = if let Some(pin) = pin {
            Some(self.get_pinuv_auth_token_with_permission(
                pin,
                super::pin::Permission::LargeBlobWrite,
            )?)
        } else {
            None
        };

        let send_payload = large_blobs_command::create_payload(
            pin_token,
            offset,
            get,
            set,
            self.pin_protocol_version,
        )?;
        let response_cbor = ctaphid::ctaphid_cbor(self, &send_payload)?;

        large_blobs_response::parse_cbor(&response_cbor)
    }
}

/// Response member 0x01 (config): the requested bytes.
fn parse_config(bytes: &[u8]) -> Result<Vec<u8>> {
    let maps = util_ciborium::cbor_bytes_to_map(bytes)?;
    for (key, val) in &maps {
        if util_ciborium::is_integer(key) && util_ciborium::integer_to_i64(key)? == 0x01 {
            return util_ciborium::cbor_value_to_vec_u8(val);
        }
    }
    Err(anyhow!("largeBlobs response has no config member"))
}
