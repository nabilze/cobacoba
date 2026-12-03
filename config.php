<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    ini_set('session.cookie_httponly', '1');
    ini_set('session.use_strict_mode', '1');
    session_start();
}

// Load local .env values when present. Existing server environment variables
// (such as Railway Variables) take priority and are never overwritten.
$envFile = __DIR__ . '/.env';
if (is_file($envFile) && is_readable($envFile)) {
    foreach (file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) {
            continue;
        }

        [$name, $value] = explode('=', $line, 2);
        $name = trim($name);
        $value = trim($value);

        if ($name !== '' && getenv($name) === false && !isset($_ENV[$name])) {
            $value = trim($value, " \"'");
            putenv($name . '=' . $value);
            $_ENV[$name] = $value;
        }
    }
}

function env_val(string $key, string $default = ''): string {
    $val = getenv($key);
    if ($val !== false && $val !== '') return (string)$val;
    if (!empty($_ENV[$key])) return (string)$_ENV[$key];
    if (!empty($_SERVER[$key])) return (string)$_SERVER[$key];
    return $default;
}

define('DB_HOST', env_val('MYSQLHOST', env_val('DB_HOST', '127.0.0.1')));
define('DB_NAME', env_val('MYSQLDATABASE', env_val('DB_NAME', 'mytask_db')));
define('DB_USER', env_val('MYSQLUSER', env_val('DB_USER', 'root')));
define('DB_PASS', env_val('MYSQLPASSWORD', env_val('DB_PASS', '')));
define('DB_PORT', env_val('MYSQLPORT', env_val('DB_PORT', '3306')));

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB

function db(): PDO {
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;

    $dsn = 'mysql:host=' . DB_HOST . ';port=' . DB_PORT . ';dbname=' . DB_NAME . ';charset=utf8mb4';
    $options = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ];

    if (DB_HOST !== '127.0.0.1' && DB_HOST !== 'localhost') {
        $sslVerify = defined('Pdo\Mysql::ATTR_SSL_VERIFY_SERVER_CERT')
            ? constant('Pdo\Mysql::ATTR_SSL_VERIFY_SERVER_CERT')
            : (defined('PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT') ? constant('PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT') : null);

        $sslCa = defined('Pdo\Mysql::ATTR_SSL_CA')
            ? constant('Pdo\Mysql::ATTR_SSL_CA')
            : (defined('PDO::MYSQL_ATTR_SSL_CA') ? constant('PDO::MYSQL_ATTR_SSL_CA') : null);

        if ($sslVerify !== null) {
            $options[$sslVerify] = false;
        }
        if ($sslCa !== null && is_file('/etc/ssl/certs/ca-certificates.crt')) {
            $options[$sslCa] = '/etc/ssl/certs/ca-certificates.crt';
        }
    }

    try {
        $pdo = new PDO($dsn, DB_USER, DB_PASS, $options);
    } catch (PDOException $e) {
        http_response_code(500);
        exit('Koneksi Database Gagal: ' . htmlspecialchars($e->getMessage()));
    }
    return $pdo;
}

function e(?string $value): string {
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function redirect(string $path): never {
    header('Location: ' . $path);
    exit;
}

function is_logged_in(): bool {
    return isset($_SESSION['user']['id']);
}

function require_login(): void {
    if (!is_logged_in()) redirect('login.php');
}

function require_role(string $role): void {
    require_login();
    if (($_SESSION['user']['role'] ?? '') !== $role) {
        http_response_code(403);
        exit('Akses ditolak.');
    }
}

function csrf_token(): string {
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function verify_csrf(): void {
    $token = $_POST['csrf'] ?? '';
    if (!is_string($token) || !hash_equals(csrf_token(), $token)) {
        http_response_code(419);
        exit('Sesi formulir tidak valid. Silakan kembali dan coba lagi.');
    }
}

function flash(string $message, string $type = 'success'): void {
    $_SESSION['flash'] = ['message' => $message, 'type' => $type];
}

function show_flash(): void {
    if (!empty($_SESSION['flash'])) {
        $f = $_SESSION['flash'];
        echo '<div class="alert ' . e($f['type']) . '">' . e($f['message']) . '</div>';
        unset($_SESSION['flash']);
    }
}

function current_user(): array {
    return $_SESSION['user'] ?? [];
}