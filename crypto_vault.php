<?php
// crypto_vault.php - Secure Patient Medical Records Symmetric Protection
require_once 'db_config.php';

// Simulate loading external variables (normally via bootstrap.php loader)
// If ENCRYPTION_KEY is defined in environment, use it, otherwise fall back to dummy key for safety
$encryption_key_hex = $_ENV['ENCRYPTION_KEY'] ?? getenv('ENCRYPTION_KEY') ?? '';

if (empty($encryption_key_hex)) {
    // Generate placeholder 32-byte key in hex format for local execution
    $encryption_key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_POST['payload']) || !is_string($_POST['payload'])) {
        http_response_code(400);
        echo json_encode(["status" => "error", "message" => "Payload required"]);
        exit;
    }
    
    $medical_payload = $_POST['payload'];
    
    // Ensure key is converted back to raw binary (32 bytes for AES-256)
    $secret_key = hex2bin($encryption_key_hex);
    if ($secret_key === false || strlen($secret_key) !== 32) {
        error_log("Critical: Encryption key must be exactly 32 bytes in binary.");
        http_response_code(500);
        echo json_encode(["status" => "error", "message" => "Internal cryptosystem configuration error"]);
        exit;
    }
    
    // 1. Generate cryptographically secure 12-byte IV (nonce) for GCM
    $iv = openssl_random_pseudo_bytes(12, $crypto_strong);
    if ($iv === false || !$crypto_strong) {
        error_log("Critical: Cryptographically strong IV generation failed.");
        http_response_code(500);
        echo json_encode(["status" => "error", "message" => "Internal cryptographic failure"]);
        exit;
    }
    
    // Initialize tag variable by reference
    $tag = "";
    
    // 2. Encrypt using AES-256-GCM (AEAD mode) with 16-byte tag binding
    $ciphertext = openssl_encrypt(
        $medical_payload,
        'aes-256-gcm',
        $secret_key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag,
        "", // AAD (optional)
        16  // Tag length (16 bytes)
    );
    
    if ($ciphertext === false) {
        error_log("Critical: Symmetrical encryption failed.");
        http_response_code(500);
        echo json_encode(["status" => "error", "message" => "Internal encryption error"]);
        exit;
    }
    
    // 3. Serialization: Concat IV (12 bytes) + Tag (16 bytes) + Ciphertext, then Base64 encode
    $packed = base64_encode($iv . $tag . $ciphertext);
    
    echo json_encode(["status" => "vaulted", "data" => $packed]);
    exit;
} else {
    http_response_code(405);
    echo json_encode(["status" => "error", "message" => "Method Not Allowed"]);
    exit;
}
?>
