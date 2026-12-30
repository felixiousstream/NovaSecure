use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadCore, KeyInit, OsRng},
};

const NONCE_LENGTH: usize = 24;

#[derive(Debug, PartialEq, Eq)]
pub enum SecretError {
    MissingKey,
    InvalidKey,
    InvalidEnvelope,
    EncryptionFailed,
    DecryptionFailed,
}

pub struct SecretBox(XChaCha20Poly1305);

impl SecretBox {
    pub fn from_env() -> Result<Self, SecretError> {
        let encoded =
            std::env::var("NOVOSECURE_SECRETS_KEY").map_err(|_| SecretError::MissingKey)?;
        let key = STANDARD
            .decode(encoded.trim())
            .map_err(|_| SecretError::InvalidKey)?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(&key).map_err(|_| SecretError::InvalidKey)?;
        Ok(Self(cipher))
    }

    pub fn encrypt(&self, context: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SecretError> {
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ciphertext = self
            .0
            .encrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad: context,
                },
            )
            .map_err(|_| SecretError::EncryptionFailed)?;
        let mut envelope = Vec::with_capacity(nonce.len() + ciphertext.len());
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&ciphertext);
        Ok(envelope)
    }

    pub fn decrypt(&self, context: &[u8], envelope: &[u8]) -> Result<Vec<u8>, SecretError> {
        let (nonce, ciphertext) = envelope
            .split_at_checked(NONCE_LENGTH)
            .ok_or(SecretError::InvalidEnvelope)?;
        self.0
            .decrypt(
                XNonce::from_slice(nonce),
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad: context,
                },
            )
            .map_err(|_| SecretError::DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_and_decrypts_with_authenticated_envelope() {
        let cipher = XChaCha20Poly1305::new_from_slice(&[42; 32]).unwrap();
        let secret_box = SecretBox(cipher);
        let context = b"tapo:account@example.test";
        let envelope = secret_box.encrypt(context, b"device-secret").unwrap();

        assert_ne!(envelope, b"device-secret");
        assert_eq!(
            secret_box.decrypt(context, &envelope).unwrap(),
            b"device-secret".to_vec()
        );
        assert_eq!(
            secret_box.decrypt(b"tapo:another@example.test", &envelope),
            Err(SecretError::DecryptionFailed)
        );
    }

    #[test]
    fn rejects_tampered_envelope() {
        let cipher = XChaCha20Poly1305::new_from_slice(&[42; 32]).unwrap();
        let secret_box = SecretBox(cipher);
        let context = b"tapo:account@example.test";
        let mut envelope = secret_box.encrypt(context, b"device-secret").unwrap();
        *envelope.last_mut().unwrap() ^= 1;

        assert_eq!(
            secret_box.decrypt(context, &envelope),
            Err(SecretError::DecryptionFailed)
        );
    }

    #[test]
    fn rejects_envelopes_shorter_than_nonce() {
        let cipher = XChaCha20Poly1305::new_from_slice(&[42; 32]).unwrap();
        let secret_box = SecretBox(cipher);

        assert_eq!(
            secret_box.decrypt(b"context", &[0; 8]),
            Err(SecretError::InvalidEnvelope)
        );
    }
}
