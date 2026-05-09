<?php
/**
 * Simple PHP API for XAMPP
 * Serves JSON data from the data/ folder
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE');
header('Access-Control-Allow-Headers: Content-Type');

$entities = ['networks', 'logs', 'process', 'events'];
$dataDir = __DIR__ . '/data/';

// Get entity from query parameter
$entity = $_GET['entity'] ?? '';

if (empty($entity) || !in_array($entity, $entities)) {
    http_response_code(400);
    echo json_encode(['error' => 'Invalid entity. Use: networks, logs, process, or events']);
    exit;
}

$filePath = $dataDir . $entity . '.json';

// Handle different HTTP methods
$method = $_SERVER['REQUEST_METHOD'];

switch ($method) {
    case 'GET':
        // Read and return JSON data
        if (file_exists($filePath)) {
            $data = json_decode(file_get_contents($filePath), true);
            echo json_encode($data ? $data : []);
        } else {
            echo json_encode([]);
        }
        break;
        
    case 'POST':
        // Add new item
        $input = json_decode(file_get_contents('php://input'), true);
        if (!$input) {
            http_response_code(400);
            echo json_encode(['error' => 'Invalid JSON']);
            exit;
        }
        
        $data = [];
        if (file_exists($filePath)) {
            $data = json_decode(file_get_contents($filePath), true) ?: [];
        }
        
        // Generate new ID
        $maxId = 0;
        foreach ($data as $item) {
            if (isset($item['id']) && $item['id'] > $maxId) {
                $maxId = $item['id'];
            }
        }
        $input['id'] = $maxId + 1;
        $input['created_at'] = time();
        
        $data[] = $input;
        file_put_contents($filePath, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        
        http_response_code(201);
        echo json_encode($input);
        break;
        
    case 'PUT':
        // Update item
        $itemId = $_GET['id'] ?? null;
        if (!$itemId) {
            http_response_code(400);
            echo json_encode(['error' => 'Item ID required']);
            exit;
        }
        
        $input = json_decode(file_get_contents('php://input'), true);
        if (!$input) {
            http_response_code(400);
            echo json_encode(['error' => 'Invalid JSON']);
            exit;
        }
        
        $data = [];
        if (file_exists($filePath)) {
            $data = json_decode(file_get_contents($filePath), true) ?: [];
        }
        
        $found = false;
        foreach ($data as &$item) {
            if (isset($item['id']) && $item['id'] == $itemId) {
                $item = array_merge($item, $input);
                $found = true;
                break;
            }
        }
        
        if (!$found) {
            http_response_code(404);
            echo json_encode(['error' => 'Item not found']);
            exit;
        }
        
        file_put_contents($filePath, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        echo json_encode($data[array_search($itemId, array_column($data, 'id'))]);
        break;
        
    case 'DELETE':
        // Delete item
        $itemId = $_GET['id'] ?? null;
        if (!$itemId) {
            http_response_code(400);
            echo json_encode(['error' => 'Item ID required']);
            exit;
        }
        
        $data = [];
        if (file_exists($filePath)) {
            $data = json_decode(file_get_contents($filePath), true) ?: [];
        }
        
        $originalCount = count($data);
        $data = array_filter($data, function($item) use ($itemId) {
            return !isset($item['id']) || $item['id'] != $itemId;
        });
        $data = array_values($data); // Re-index array
        
        if (count($data) == $originalCount) {
            http_response_code(404);
            echo json_encode(['error' => 'Item not found']);
            exit;
        }
        
        file_put_contents($filePath, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        http_response_code(204);
        break;
        
    default:
        http_response_code(405);
        echo json_encode(['error' => 'Method not allowed']);
        break;
}
?>
