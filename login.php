<?php
require __DIR__ . '/config.php';
if (is_logged_in()) redirect('index.php');

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();
    $email = trim(strtolower($_POST['email'] ?? ''));
    $password = trim($_POST['password'] ?? '');

    $pdo = db();

    // Pastikan akun default tersedia dengan hash PHP asli untuk '123456'
    $countUsers = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
    if ($countUsers === 0) {
        $defaultHash = password_hash('123456', PASSWORD_DEFAULT);
        $seed = $pdo->prepare('INSERT IGNORE INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)');
        $seed->execute(['Nabil', 'mahasiswa@kampus.ac.id', $defaultHash, 'student']);
        $seed->execute(['Dosen Pengampu', 'dosen@kampus.ac.id', $defaultHash, 'lecturer']);
    }

    $stmt = $pdo->prepare('SELECT id, name, email, password_hash, role FROM users WHERE LOWER(TRIM(email)) = ? LIMIT 1');
    $stmt->execute([$email]);
    $user = $stmt->fetch();

    if (!$user) {
        $error = 'Email tidak terdaftar di database (' . $email . ').';
    } elseif (!password_verify($password, $user['password_hash'])) {
        $error = 'Password salah untuk akun ' . $user['email'] . '.';
    } else {
        session_regenerate_id(true);
        $_SESSION['user'] = [
            'id' => (int)$user['id'],
            'name' => $user['name'],
            'email' => $user['email'],
            'role' => $user['role'],
        ];
        redirect('index.php');
    }
}

$pageTitle = 'Masuk';
require __DIR__ . '/partials/header.php';
?>
<div class="auth-wrap"><section class="auth-card">
  <h1>Selamat datang 👋</h1><p class="muted">Portal pengumpulan tugas kuliah dalam satu ruang yang rapi.</p>
  <?php if ($error): ?><div class="alert error"><?= e($error) ?></div><?php endif; ?>
  <form method="post">
    <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
    <div class="field"><label>Email</label><input type="email" name="email" required autocomplete="username" value="<?= e($_POST['email'] ?? '') ?>"></div>
    <div class="field"><label>Password</label><input type="password" name="password" required autocomplete="current-password"></div>
    <button class="btn" style="width:100%">Masuk</button>
  </form>
  <p class="muted" style="margin:18px 0 0;text-align:center">Akun mahasiswa dibuat oleh pengelola website.</p>
</section></div>
<?php require __DIR__ . '/partials/footer.php'; ?>