pub mod aes_cbc;
pub mod aes_ecb;
pub mod des3;
pub mod key_data;
pub mod mod_xtea;
pub mod sm4;
pub mod utils;
pub mod zuc;

use aes_cbc::AesCbcCipher;
use aes_ecb::AesEcbCipher;
use des3::{DesEdeCbcCipher, DesEdeEcbCipher};
use mod_xtea::{ModXteaCipher, ModXteaIvCipher};
use sm4::{Sm4CbcCipher, Sm4EcbCipher};
use zuc::ZucCipher;

pub trait CctpCipher: Send + Sync {
    fn algorithm_name(&self) -> &'static str;
    fn encrypt(&self, text: &str) -> String;
    fn decrypt(&self, hex_text: &str) -> Result<String, String>;
}

#[cfg(test)]
pub const ALL_ALGO_IDS: [&str; 9] = [
    "CAFBCBAD-B6E7-4CAB-8A67-14D39F00CE1E",
    "A474B1C2-3DE0-4EA2-8C5F-7093409CE6C4",
    "5BFBA864-BBA9-42DB-8EAD-49B5F412BD81",
    "6E0B65FF-0B5B-459C-8FCE-EC7F2BEA9FF5",
    "B809531F-0007-4B5B-923B-4BD560398113",
    "F3974434-C0DD-4C20-9E87-DDB6814A1C48",
    "ED382482-F72C-4C41-A76D-28EEA0F1F2AF",
    "B3047D4E-67DF-4864-A6A5-DF9B9E525C79",
    "C32C68F9-CA81-4260-A329-BBAFD1A9CCD1",
];

pub fn create_cipher(algo_id: &str) -> Result<Box<dyn CctpCipher>, String> {
    match algo_id {
        "CAFBCBAD-B6E7-4CAB-8A67-14D39F00CE1E" => Ok(Box::new(AesCbcCipher::new(
            key_data::KEY1_CAFBCBAD,
            key_data::KEY2_CAFBCBAD,
            key_data::IV_CAFBCBAD,
        ))),
        "A474B1C2-3DE0-4EA2-8C5F-7093409CE6C4" => Ok(Box::new(AesEcbCipher::new(
            key_data::KEY1_A474B1C2,
            key_data::KEY2_A474B1C2,
        ))),
        "5BFBA864-BBA9-42DB-8EAD-49B5F412BD81" => Ok(Box::new(DesEdeCbcCipher::new(
            key_data::KEY1_5BFBA864,
            key_data::KEY2_5BFBA864,
            key_data::IV_5BFBA864,
        ))),
        "6E0B65FF-0B5B-459C-8FCE-EC7F2BEA9FF5" => Ok(Box::new(DesEdeEcbCipher::new(
            key_data::KEY1_6E0B65FF,
            key_data::KEY2_6E0B65FF,
        ))),
        "B809531F-0007-4B5B-923B-4BD560398113" => Ok(Box::new(ZucCipher::new(
            key_data::KEY_B809531F,
            key_data::IV_B809531F,
        ))),
        "F3974434-C0DD-4C20-9E87-DDB6814A1C48" => Ok(Box::new(Sm4CbcCipher::new(
            key_data::KEY_F3974434,
            key_data::IV_F3974434,
        ))),
        "ED382482-F72C-4C41-A76D-28EEA0F1F2AF" => {
            Ok(Box::new(Sm4EcbCipher::new(key_data::KEY_ED382482)))
        }
        "B3047D4E-67DF-4864-A6A5-DF9B9E525C79" => Ok(Box::new(ModXteaCipher::new(
            key_data::KEY1_B3047D4E,
            key_data::KEY2_B3047D4E,
            key_data::KEY3_B3047D4E,
        ))),
        "C32C68F9-CA81-4260-A329-BBAFD1A9CCD1" => Ok(Box::new(ModXteaIvCipher::new(
            key_data::KEY1_C32C68F9,
            key_data::KEY2_C32C68F9,
            key_data::KEY3_C32C68F9,
            key_data::IV_C32C68F9,
        ))),
        _ => Err(format!("unknown algorithm: {algo_id}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_plaintexts() -> Vec<String> {
        let pattern = "0123456789abcdefghijklmnopqrstuvwxyz";
        let mut long_text = String::new();
        while long_text.len() < 1024 {
            long_text.push_str(pattern);
        }
        long_text.truncate(1024);
        vec![
            "".to_string(),
            "A".to_string(),
            "01234567".to_string(),
            "0123456789abcdef".to_string(),
            "0123456789abcde".to_string(),
            "你好世界测试啊".to_string(),
            long_text,
        ]
    }

    #[test]
    fn all_nine_ciphers_round_trip() {
        let plains = test_plaintexts();
        for algo in ALL_ALGO_IDS {
            let cipher = create_cipher(algo).expect("create cipher");
            for (idx, plain) in plains.iter().enumerate() {
                let enc = cipher.encrypt(plain);
                assert!(
                    enc.chars().all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c)),
                    "Encrypted output for {algo} p{} must be uppercase hex",
                    idx + 1
                );
                let dec = cipher.decrypt(&enc).expect("decrypt");
                assert_eq!(plain, &dec, "Round-trip mismatch for {algo} p{}", idx + 1);
            }
        }
    }

    #[test]
    fn md5_hex_matches_standard_vector() {
        assert_eq!(
            "900150983cd24fb0d6963f7d28e17f72",
            utils::md5_hex_lower("abc")
        );
    }

    #[test]
    fn unknown_algo_id_errors() {
        assert!(create_cipher("00000000-0000-0000-0000-000000000000").is_err());
    }
}
