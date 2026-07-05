<?php
use PHPUnit\Framework\TestCase;

class CryptoVaultTest extends TestCase
{
    private $encryption_key;

    protected function setUp(): void
    {
        // 32-byte key in hex (64 hex characters)
        $this->encryption_key = hex2bin("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    }

    /**
     * Test Case 1: Valid Encryption & Decryption Lifecycle
     */
    public function testValidEncryptionDecryption()
    {
        $payload = "DIAGNOSIS: Stage-2 Carcinoma. TREATMENT: Chemotherapy cycle 1. STATUS: Critical.";
        
        // Encrypt
        $iv = openssl_random_pseudo_bytes(12);
        $tag = "";
        $ciphertext = openssl_encrypt($payload, 'aes-256-gcm', $this->encryption_key, OPENSSL_RAW_DATA, $iv, $tag, "", 16);
        $this->assertNotFalse($ciphertext);
        
        // Pack
        $packed = base64_encode($iv . $tag . $ciphertext);
        
        // Unpack & Decrypt
        $decoded = base64_decode($packed);
        $extracted_iv = substr($decoded, 0, 12);
        $extracted_tag = substr($decoded, 12, 16);
        $extracted_ciphertext = substr($decoded, 28);
        
        $decrypted = openssl_decrypt($extracted_ciphertext, 'aes-256-gcm', $this->encryption_key, OPENSSL_RAW_DATA, $extracted_iv, $extracted_tag);
        
        $this->assertEquals($payload, $decrypted);
    }

    /**
     * Test Case 2: Tampered Ciphertext Path (AEAD Tag Verification Failure)
     */
    public function testTamperedCiphertextFailure()
    {
        $payload = "DIAGNOSIS: Stage-2 Carcinoma. TREATMENT: Chemotherapy cycle 1. STATUS: Critical.";
        
        // Encrypt and Pack
        $iv = openssl_random_pseudo_bytes(12);
        $tag = "";
        $ciphertext = openssl_encrypt($payload, 'aes-256-gcm', $this->encryption_key, OPENSSL_RAW_DATA, $iv, $tag, "", 16);
        $packed = base64_encode($iv . $tag . $ciphertext);
        
        // Simulate tampering: Decode, modify the last byte of ciphertext, and pack back
        $decoded = base64_decode($packed);
        $last_index = strlen($decoded) - 1;
        // Flip bits of the last byte to simulate tampering
        $decoded[$last_index] = chr(ord($decoded[$last_index]) ^ 0xFF);
        
        // Unpack & Decrypt modified payload
        $extracted_iv = substr($decoded, 0, 12);
        $extracted_tag = substr($decoded, 12, 16);
        $extracted_ciphertext = substr($decoded, 28);
        
        // AEAD verification should fail (returns false) because the tag no longer matches
        $decrypted = openssl_decrypt($extracted_ciphertext, 'aes-256-gcm', $this->encryption_key, OPENSSL_RAW_DATA, $extracted_iv, $extracted_tag);
        
        $this->assertFalse($decrypted);
    }

    /**
     * Test Case 3: Argon2id Hash Verification Logic
     */
    public function testArgon2idHashVerification()
    {
        $password = "doctorsecret";
        
        // Generate Argon2id hash with specific security parameters
        $options = [
            'memory_cost' => 65536, // 64 MB
            'time_cost'   => 4,     // 4 iterations
            'threads'     => 2      // 2 threads
        ];
        $hash = password_hash($password, PASSWORD_ARGON2ID, $options);
        
        $this->assertStringStartsWith('$argon2id$', $hash);
        
        // Verify correct password matches the hash
        $this->assertTrue(password_verify($password, $hash));
        
        // Verify incorrect password fails validation
        $this->assertFalse(password_verify("wrong_password", $hash));
    }
}
?>
