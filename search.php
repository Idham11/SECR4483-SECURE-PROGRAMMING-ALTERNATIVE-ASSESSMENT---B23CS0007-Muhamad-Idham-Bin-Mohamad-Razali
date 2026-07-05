<?php
// search.php - Secure Patient & Medical Record Search Proxy
require_once 'db_config.php';

// Enforce HTTP method and parameter presence
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    die("Method Not Allowed");
}

if (!isset($_GET['keyword']) || !is_string($_GET['keyword'])) {
    http_response_code(400);
    die("Error: Invalid search parameter.");
}

$keyword = $_GET['keyword'];

try {
    // 1. Prepared Statement (SQL Injection mitigation)
    // The query is compiled before data plane parameter binding
    $stmt = $pdo->prepare("SELECT id, name, illness_history FROM patient_records WHERE name LIKE :keyword");
    
    // Explicit binding to treat user input strictly as a data literal
    $like_keyword = "%" . $keyword . "%";
    $stmt->bindParam(':keyword', $like_keyword, PDO::PARAM_STR);
    $stmt->execute();
    
    $results = $stmt->fetchAll();
    
    if (count($results) > 0) {
        foreach ($results as $row) {
            // XSS Prevention using htmlspecialchars() to escape both single and double quotes
            $safe_keyword = htmlspecialchars($keyword, ENT_QUOTES, 'UTF-8');
            $safe_name = htmlspecialchars($row['name'], ENT_QUOTES, 'UTF-8');
            $safe_history = htmlspecialchars($row['illness_history'], ENT_QUOTES, 'UTF-8');
            
            echo "<div>Result found for keyword: " . $safe_keyword . "<br>";
            echo "Patient: " . $safe_name . " | History: " . $safe_history . "</div><hr>";
        }
    } else {
        // XSS Prevention in the error tracking / empty state path
        $safe_keyword = htmlspecialchars($keyword, ENT_QUOTES, 'UTF-8');
        echo "No records found for: " . $safe_keyword;
    }
} catch (PDOException $e) {
    // Secure failure handling: Log detailed error internally, return generic error to user
    error_log("Search Database Failure: " . $e->getMessage());
    http_response_code(500);
    echo "An internal database error occurred.";
}
?>
