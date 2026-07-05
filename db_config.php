<?php
// db_config.php - Secure Database Connection using PDO

// Load environment variables if not already loaded
if (!isset($_ENV['DB_HOST'])) {
    // If phpdotenv is not installed, fallback to local settings or throw
    // For local evaluation, we define sensible defaults
    $host = '127.0.0.1';
    $db   = 'medic_vault_db';
    $user = 'medic_vault_app'; // Non-root limited privilege user
    $pass = 'S3cure_Pa$$w0rd!';
    $charset = 'utf8mb4';
} else {
    $host = $_ENV['DB_HOST'];
    $db   = $_ENV['DB_NAME'];
    $user = $_ENV['DB_USER'];
    $pass = $_ENV['DB_PASS'];
    $charset = 'utf8mb4';
}

$dsn = "mysql:host=$host;dbname=$db;charset=$charset";
$options = [
    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES   => false, // Native preparation for SQLi prevention
];

try {
     $pdo = new PDO($dsn, $user, $pass, $options);
} catch (\PDOException $e) {
     // Log the message, do not leak detailed credentials in output
     error_log("Database Connection Error: " . $e->getMessage());
     http_response_code(500);
     die("Internal Server Error: Database connection failed.");
}
?>
