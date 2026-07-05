<?php
// auth.php - Secure Staff Key Authentication System
require_once 'db_config.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_POST['auth_key']) || !is_string($_POST['auth_key'])) {
        http_response_code(400);
        die("Error: Authentication key required.");
    }
    
    if (!isset($_POST['username']) || !is_string($_POST['username'])) {
        http_response_code(400);
        die("Error: Username required.");
    }
    
    $inputKey = $_POST['auth_key'];
    $username = $_POST['username'];
    
    // Secure Boundary Checks (Character vs Byte length)
    // 1. Character-length constraint check (conforming to business logic)
    $char_length = mb_strlen($inputKey, 'UTF-8');
    if ($char_length > 128) {
        http_response_code(400);
        die("Error: Authentication key exceeds character length limit.");
    }
    
    // 2. Byte-length constraint check (mitigating memory exhaustion/DoS)
    $byte_length = strlen($inputKey);
    if ($byte_length > 256) {
        http_response_code(400);
        die("Error: Payload byte size limit exceeded.");
    }
    
    try {
        // Query stored hash (previously migrated to Argon2id)
        $stmt = $pdo->prepare("SELECT auth_key_hash FROM staff_credentials WHERE username = :username");
        $stmt->bindParam(':username', $username, PDO::PARAM_STR);
        $stmt->execute();
        $row = $stmt->fetch();
        
        if ($row) {
            $stored_hash = $row['auth_key_hash'];
            
            // Verify Argon2id hash natively
            if (password_verify($inputKey, $stored_hash)) {
                // Secure Session Initialization
                if (session_status() == PHP_SESSION_NONE) {
                    session_start();
                }
                session_regenerate_id(true); // Prevent session fixation
                $_SESSION['authenticated'] = true;
                $_SESSION['username'] = $username;
                
                echo "Access Granted.";
            } else {
                // Constant-time failure path
                http_response_code(401);
                echo "Access Denied.";
            }
        } else {
            // Generic denial to prevent username enumeration
            http_response_code(401);
            echo "Access Denied.";
        }
    } catch (PDOException $e) {
        error_log("Authentication Database Failure: " . $e->getMessage());
        http_response_code(500);
        echo "An internal error occurred.";
    }
} else {
    http_response_code(405);
    die("Method Not Allowed");
}
?>
