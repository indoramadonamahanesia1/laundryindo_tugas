<?php

declare(strict_types=1);

session_start();

if (!isset($_SESSION['user_id'])) {
    header("Location: ../auth/masuk.php");
    exit;
}

require_once __DIR__ . '/../koneksi/koneksi.php';

date_default_timezone_set('Asia/Jakarta');

$userId = (int) $_SESSION['user_id'];

if ($userId < 1) {
    session_unset();
    session_destroy();
    header("Location: ../auth/masuk.php");
    exit;
}

$success = '';
$error = '';

/* ==========================================
   FUNGSI
========================================== */

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

function postString(string $key): string
{
    $value = $_POST[$key] ?? '';
    return is_string($value) ? trim($value) : '';
}

/* ==========================================
   CSRF TOKEN
========================================== */

if (empty($_SESSION['csrf_profile'])) {
    $_SESSION['csrf_profile'] = bin2hex(random_bytes(32));
}

$csrfToken = $_SESSION['csrf_profile'];

/* ==========================================
   AMBIL DATA USER DAN CEK ROLE ADMIN
========================================== */

$stmt = $conn->prepare("
    SELECT id, username, email, password, role, created_at
    FROM users
    WHERE id = ?
    LIMIT 1
");

$stmt->bind_param("i", $userId);
$stmt->execute();

$user = $stmt->get_result()->fetch_assoc();

$stmt->close();

if (!$user) {
    session_unset();
    session_destroy();
    header("Location: ../auth/masuk.php");
    exit;
}

if ($user['role'] === 'user') {
    header("Location: ../pengguna/home.php");
    exit;
}

if ($user['role'] !== 'admin') {
    session_unset();
    session_destroy();
    header("Location: ../auth/masuk.php");
    exit;
}

/* ==========================================
   PROSES FORM
========================================== */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $submittedToken = postString('csrf_token');

    if (
        $submittedToken === '' ||
        !hash_equals($csrfToken, $submittedToken)
    ) {
        $error = 'Permintaan tidak valid. Silakan muat ulang halaman.';
    } else {

        $action = postString('action');

        /* ======================================
           UPDATE USERNAME DAN EMAIL
        ====================================== */

        if ($action === 'update_profile') {

            $newUsername = postString('username');
            $newEmail = postString('email');

            if ($newUsername === '' || $newEmail === '') {

                $error = 'Username dan email wajib diisi.';
            } elseif (
                strlen($newUsername) < 3 ||
                strlen($newUsername) > 30
            ) {

                $error = 'Username harus terdiri dari 3-30 karakter.';
            } elseif (!preg_match('/^[a-zA-Z0-9_.]+$/', $newUsername)) {

                $error = 'Username hanya boleh menggunakan huruf, angka, titik, dan garis bawah.';
            } elseif (
                strlen($newEmail) > 100 ||
                !filter_var($newEmail, FILTER_VALIDATE_EMAIL)
            ) {

                $error = 'Format email tidak valid.';
            } else {

                try {

                    // Cek username milik pengguna lain

                    $check = $conn->prepare("
                        SELECT id
                        FROM users
                        WHERE username = ? AND id != ?
                        LIMIT 1
                    ");

                    $check->bind_param("si", $newUsername, $userId);
                    $check->execute();

                    $usernameExists = $check->get_result()->num_rows > 0;

                    $check->close();

                    // Cek email milik pengguna lain

                    $check = $conn->prepare("
                        SELECT id
                        FROM users
                        WHERE email = ? AND id != ?
                        LIMIT 1
                    ");

                    $check->bind_param("si", $newEmail, $userId);
                    $check->execute();

                    $emailExists = $check->get_result()->num_rows > 0;

                    $check->close();

                    if ($usernameExists) {

                        $error = 'Username sudah digunakan pengguna lain.';
                    } elseif ($emailExists) {

                        $error = 'Email sudah digunakan pengguna lain.';
                    } else {

                        $update = $conn->prepare("
                            UPDATE users
                            SET username = ?, email = ?
                            WHERE id = ?
                        ");

                        $update->bind_param(
                            "ssi",
                            $newUsername,
                            $newEmail,
                            $userId
                        );

                        $update->execute();
                        $update->close();

                        $_SESSION['username'] = $newUsername;

                        $success = 'Profil berhasil diperbarui.';
                    }
                } catch (mysqli_sql_exception $exception) {

                    error_log('[PROFILE UPDATE] ' . $exception->getMessage());

                    $error = 'Gagal memperbarui profil. Silakan coba lagi.';
                }
            }

        /* ======================================
           UPDATE PASSWORD
        ====================================== */

        } elseif ($action === 'update_password') {

            $oldPassword = $_POST['old_password'] ?? '';
            $newPassword = $_POST['new_password'] ?? '';

            if (!is_string($oldPassword) || !is_string($newPassword)) {

                $error = 'Data password tidak valid.';
            } elseif ($oldPassword === '' || $newPassword === '') {

                $error = 'Semua kolom password wajib diisi.';
            } elseif (!password_verify($oldPassword, $user['password'])) {

                $error = 'Password lama yang kamu masukkan salah.';
            } elseif (strlen($newPassword) < 8) {

                $error = 'Password baru minimal 8 karakter.';
            } elseif (strlen($newPassword) > 4096) {

                $error = 'Password baru terlalu panjang.';
            } elseif (password_verify($newPassword, $user['password'])) {

                $error = 'Password baru tidak boleh sama dengan password lama.';
            } else {

                try {

                    $hashedPassword = password_hash(
                        $newPassword,
                        PASSWORD_DEFAULT
                    );

                    $update = $conn->prepare("
                        UPDATE users
                        SET password = ?
                        WHERE id = ?
                    ");

                    $update->bind_param(
                        "si",
                        $hashedPassword,
                        $userId
                    );

                    $update->execute();
                    $update->close();

                    $success = 'Password berhasil diubah.';
                } catch (mysqli_sql_exception $exception) {

                    error_log('[PASSWORD UPDATE] ' . $exception->getMessage());

                    $error = 'Gagal mengubah password. Silakan coba lagi.';
                }
            }

        } else {

            $error = 'Permintaan tidak dikenali.';
        }
    }

    /* ======================================
       AMBIL ULANG DATA TERBARU
    ====================================== */

    $stmt = $conn->prepare("
        SELECT id, username, email, password, role, created_at
        FROM users
        WHERE id = ?
        LIMIT 1
    ");

    $stmt->bind_param("i", $userId);
    $stmt->execute();

    $updatedUser = $stmt->get_result()->fetch_assoc();

    $stmt->close();

    if (!$updatedUser || $updatedUser['role'] !== 'admin') {
        session_unset();
        session_destroy();
        header("Location: ../auth/masuk.php");
        exit;
    }

    $user = $updatedUser;
}

/* ==========================================
   DATA TAMPILAN
========================================== */

$username = e((string) $user['username']);
$email = e((string) $user['email']);

$initial = strtoupper(substr((string) $user['username'], 0, 1));

$createdTimestamp = strtotime((string) $user['created_at']);

$createdAt = $createdTimestamp !== false
    ? date('d M Y', $createdTimestamp)
    : '-';

?>

<!DOCTYPE html>
<html lang="id">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Profile - LaundryIndo Admin</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">

    <link rel="stylesheet" href="home.css?v=<?= filemtime(__DIR__ . '/home.css') ?>">
    <link rel="stylesheet" href="profile.css?v=<?= filemtime(__DIR__ . '/profile.css') ?>">

</head>

<body>

    <!-- NAVBAR -->

    <header class="navbar">

        <div class="nav-left">

            <button
                type="button"
                class="hamburger"
                id="hamburger"
                aria-label="Buka menu"
                aria-expanded="false">

                <span></span>
                <span></span>
                <span></span>

            </button>

            <div class="brand-logo">

                <svg width="23" height="23" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M20 8.5 12 4 4 8.5V20h16V8.5Z" />
                    <path d="M9 20v-6h6v6" />
                    <path d="m8 8 4 2 4-2" />
                </svg>

            </div>

            <div class="brand-name">
                LaundryIndo
                <small>ADMIN</small>
            </div>

        </div>

        <div class="nav-right">

            <div class="profile">

                <div class="profile-avatar">
                    <?= e($initial) ?>
                </div>

                <div class="profile-info">
                    <p>Administrator</p>
                    <h4><?= $username ?></h4>
                </div>

            </div>

        </div>

    </header>


    <!-- OVERLAY MOBILE -->

    <div class="sidebar-overlay" id="sidebarOverlay"></div>


    <!-- SIDEBAR -->

    <aside class="sidebar" id="sidebar">

        <div class="sidebar-label">MENU ADMIN</div>

        <nav class="menu-list">

            <a href="home.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <path d="m3 10 9-7 9 7" />
                    <path d="M5 9v11h14V9" />
                    <path d="M9 20v-7h6v7" />
                </svg>
                <span>Home</span>
            </a>

            <a href="pesanan.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <path d="M8 4H5a2 2 0 0 0-2 2v3" />
                    <path d="M16 4h3a2 2 0 0 1 2 2v3" />
                    <path d="M8 20H5a2 2 0 0 1-2-2v-3" />
                    <path d="M16 20h3a2 2 0 0 0 2-2v-3" />
                    <path d="m9 12 2 2 4-4" />
                </svg>
                <span>Pesanan</span>
            </a>

            <a href="pembayaran.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <rect x="2" y="5" width="20" height="14" rx="2" />
                    <path d="M2 10h20" />
                    <path d="M6 15h4" />
                </svg>
                <span>Pembayaran</span>
            </a>

            <a href="cash.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <rect x="2" y="6" width="20" height="12" rx="2" />
                    <circle cx="12" cy="12" r="3" />
                    <path d="M6 10h.01M18 14h.01" />
                    <path d="M5 3h14M5 21h14" />
                </svg>
                <span>Cash</span>
            </a>

            <a href="voucher.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <path d="M20.5 13.5 13 21l-10-10V3h8l9.5 9.5a1.4 1.4 0 0 1 0 2Z" />
                    <circle cx="7.5" cy="7.5" r="1" />
                    <path d="m10 14 4-4" />
                    <path d="M10 10h.01M14 14h.01" />
                </svg>
                <span>Voucher Diskon</span>
            </a>

            <a href="harga.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <path d="M12 2v20" />
                    <path d="M17 5H9.5a3.5 3.5 0 0 0 0 7H14a3.5 3.5 0 0 1 0 7H6" />
                </svg>
                <span>Harga Layanan</span>
            </a>

            <a href="laporan.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <path d="M4 3h16v18H4z" />
                    <path d="M8 8h8M8 12h8M8 16h5" />
                </svg>
                <span>Laporan</span>
            </a>

            <a href="profile.php" class="menu-item active">
                <svg viewBox="0 0 24 24">
                    <circle cx="12" cy="8" r="4" />
                    <path d="M4 21a8 8 0 0 1 16 0" />
                </svg>
                <span>Profile</span>
            </a>

        </nav>

        <div class="sidebar-bottom">

            <a href="../logout/logout.php" class="logout-link">

                <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M10 17l5-5-5-5" />
                    <path d="M15 12H3" />
                    <path d="M12 3h7a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-7" />
                </svg>

                <span>Keluar</span>

            </a>

        </div>

    </aside>


    <!-- MAIN CONTENT -->

    <main class="main-content">

        <div class="page-heading">

            <div>
                <h1>Profile</h1>
                <p>Kelola informasi akun administrator LaundryIndo.</p>
            </div>

            <div class="date-label">
                <?= date('d M Y') ?>
            </div>

        </div>


        <!-- PROFILE HERO -->

        <section class="profile-hero">

            <div class="profile-hero-avatar">
                <?= e($initial) ?>
            </div>

            <div class="profile-hero-info">

                <span class="profile-status">
                    <span></span>
                    Akun Administrator
                </span>

                <h2><?= $username ?></h2>

                <p><?= $email ?></p>

                <div class="profile-joined">
                    Bergabung sejak <?= e($createdAt) ?>
                </div>

            </div>

            <div class="profile-hero-icon">

                <svg viewBox="0 0 24 24">
                    <circle cx="12" cy="8" r="4" />
                    <path d="M4 21a8 8 0 0 1 16 0" />
                </svg>

            </div>

        </section>


        <!-- AKSES HALAMAN PENGGUNA -->

        <section class="user-access-card">

            <div class="user-access-left">

                <div class="user-access-icon">
                    <svg viewBox="0 0 24 24">
                        <circle cx="12" cy="8" r="4"/>
                        <path d="M4 21a8 8 0 0 1 16 0"/>
                    </svg>
                </div>

                <div class="user-access-info">

                    <span class="user-access-badge">
                        <span></span>
                        USER PAGE ACCESS
                    </span>

                    <h3>Halaman Pengguna</h3>

                    <p>
                        Buka halaman pengguna untuk melihat tampilan
                        layanan LaundryIndo seperti pelanggan.
                    </p>

                </div>

            </div>

            <a href="../pengguna/home.php" class="user-access-button">

                <span>Masuk ke Home Pengguna</span>

                <svg viewBox="0 0 24 24">
                    <path d="M5 12h14"/>
                    <path d="m12 5 7 7-7 7"/>
                </svg>

            </a>

        </section>


        <!-- NOTIFICATION -->

        <?php if ($success !== ''): ?>

            <div class="alert alert-success">
                <span class="alert-icon">✓</span>
                <?= e($success) ?>
            </div>

        <?php endif; ?>

        <?php if ($error !== ''): ?>

            <div class="alert alert-error">
                <span class="alert-icon">!</span>
                <?= e($error) ?>
            </div>

        <?php endif; ?>


        <!-- PROFILE CONTENT -->

        <div class="profile-grid">

            <!-- INFORMASI AKUN -->

            <section class="profile-card">

                <div class="card-heading">

                    <div class="card-heading-icon">

                        <svg viewBox="0 0 24 24">
                            <circle cx="12" cy="8" r="4" />
                            <path d="M4 21a8 8 0 0 1 16 0" />
                        </svg>

                    </div>

                    <div>
                        <h3>Informasi Akun</h3>
                        <p>Perbarui informasi pribadi kamu.</p>
                    </div>

                </div>


                <form method="POST" class="profile-form">

                    <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                    <input type="hidden" name="action" value="update_profile">


                    <div class="form-group">

                        <label for="username">Username</label>

                        <div class="input-wrapper">

                            <svg viewBox="0 0 24 24">
                                <circle cx="12" cy="8" r="4" />
                                <path d="M4 21a8 8 0 0 1 16 0" />
                            </svg>

                            <input
                                type="text"
                                id="username"
                                name="username"
                                value="<?= $username ?>"
                                minlength="3"
                                maxlength="30"
                                pattern="[a-zA-Z0-9_.]+"
                                autocomplete="username"
                                required>

                        </div>

                        <small>3-30 karakter. Gunakan huruf, angka, titik, atau garis bawah.</small>

                    </div>


                    <div class="form-group">

                        <label for="email">Alamat Email</label>

                        <div class="input-wrapper">

                            <svg viewBox="0 0 24 24">
                                <rect x="3" y="5" width="18" height="14" rx="2" />
                                <path d="m3 7 9 6 9-6" />
                            </svg>

                            <input
                                type="email"
                                id="email"
                                name="email"
                                value="<?= $email ?>"
                                maxlength="100"
                                autocomplete="email"
                                required>

                        </div>

                        <small>Pastikan alamat email yang kamu masukkan benar.</small>

                    </div>


                    <div class="form-footer">

                        <button type="submit" class="save-button">
                            Simpan Perubahan
                        </button>

                    </div>

                </form>

            </section>


            <!-- KEAMANAN AKUN -->

            <section class="profile-card">

                <div class="card-heading">

                    <div class="card-heading-icon password-icon">

                        <svg viewBox="0 0 24 24">
                            <rect x="4" y="10" width="16" height="11" rx="2" />
                            <path d="M8 10V7a4 4 0 1 1 8 0v3" />
                            <path d="M12 14v3" />
                        </svg>

                    </div>

                    <div>
                        <h3>Keamanan Akun</h3>
                        <p>Ganti password untuk menjaga akun.</p>
                    </div>

                </div>


                <form method="POST" class="profile-form" id="passwordForm">

                    <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                    <input type="hidden" name="action" value="update_password">


                    <div class="form-group">

                        <label for="old_password">Password Lama</label>

                        <div class="input-wrapper">

                            <svg viewBox="0 0 24 24">
                                <rect x="4" y="10" width="16" height="11" rx="2" />
                                <path d="M8 10V7a4 4 0 1 1 8 0v3" />
                            </svg>

                            <input
                                type="password"
                                id="old_password"
                                name="old_password"
                                placeholder="Masukkan password lama"
                                autocomplete="current-password"
                                required>

                            <button
                                type="button"
                                class="toggle-password"
                                data-target="old_password"
                                aria-label="Tampilkan password">

                                <svg viewBox="0 0 24 24">
                                    <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" />
                                    <circle cx="12" cy="12" r="3" />
                                </svg>

                            </button>

                        </div>

                    </div>


                    <div class="form-group">

                        <label for="new_password">Password Baru</label>

                        <div class="input-wrapper">

                            <svg viewBox="0 0 24 24">
                                <rect x="4" y="10" width="16" height="11" rx="2" />
                                <path d="M8 10V7a4 4 0 1 1 8 0v3" />
                            </svg>

                            <input
                                type="password"
                                id="new_password"
                                name="new_password"
                                placeholder="Minimal 8 karakter"
                                minlength="8"
                                maxlength="4096"
                                autocomplete="new-password"
                                required>

                            <button
                                type="button"
                                class="toggle-password"
                                data-target="new_password"
                                aria-label="Tampilkan password">

                                <svg viewBox="0 0 24 24">
                                    <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" />
                                    <circle cx="12" cy="12" r="3" />
                                </svg>

                            </button>

                        </div>

                        <small>Password baru minimal 8 karakter.</small>

                    </div>


                    <div class="form-footer">

                        <button type="submit" class="save-button">
                            Ubah Password
                        </button>

                    </div>

                </form>

            </section>

        </div>


        <!-- INFORMASI KEAMANAN -->

        <section class="account-info-card">

            <div class="account-info-icon">

                <svg viewBox="0 0 24 24">
                    <path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z" />
                    <path d="m9 12 2 2 4-4" />
                </svg>

            </div>

            <div>
                <h3>Keamanan Data Kamu</h3>

                <p>
                    Password disimpan menggunakan password hashing.
                    Jangan berikan password kepada siapa pun.
                </p>
            </div>

        </section>


        <footer class="footer">
            © <?= date('Y') ?> LaundryIndo.
        </footer>

    </main>


    <!-- JAVASCRIPT -->

    <script>

        // ======================================
        // TAMPILKAN / SEMBUNYIKAN PASSWORD
        // ======================================

        document.querySelectorAll('.toggle-password').forEach(button => {

            button.addEventListener('click', function() {

                const targetId = this.dataset.target;
                const input = document.getElementById(targetId);

                if (!input) return;

                input.type = input.type === 'password' ? 'text' : 'password';

            });

        });


        // ======================================
        // HAMBURGER SIDEBAR
        // ======================================

        const hamburger = document.getElementById('hamburger');
        const sidebar = document.getElementById('sidebar');
        const overlay = document.getElementById('sidebarOverlay');

        function openSidebar() {

            sidebar.classList.add('show');
            overlay.classList.add('show');
            hamburger.classList.add('active');

            hamburger.setAttribute('aria-expanded', 'true');
            document.body.classList.add('sidebar-open');

        }

        function closeSidebar() {

            sidebar.classList.remove('show');
            overlay.classList.remove('show');
            hamburger.classList.remove('active');

            hamburger.setAttribute('aria-expanded', 'false');
            document.body.classList.remove('sidebar-open');

        }

        hamburger.addEventListener('click', function() {

            if (sidebar.classList.contains('show')) {
                closeSidebar();
            } else {
                openSidebar();
            }

        });

        overlay.addEventListener('click', closeSidebar);

        document.addEventListener('keydown', function(event) {

            if (event.key === 'Escape') {
                closeSidebar();
            }

        });

        window.addEventListener('resize', function() {

            if (window.innerWidth > 700) {
                closeSidebar();
            }

        });

    </script>

</body>

</html>