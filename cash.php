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

$stmt = $conn->prepare("
    SELECT username, role
    FROM users
    WHERE id = ?
    LIMIT 1
");
$stmt->bind_param("i", $userId);
$stmt->execute();
$admin = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$admin || $admin['role'] !== 'admin') {
    http_response_code(403);
    exit('Akses ditolak. Halaman ini hanya untuk admin.');
}

$username = $admin['username'];
$initial = strtoupper(substr($username, 0, 1));

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        $token = $_POST['csrf_token'] ?? '';

        if (!is_string($token) || !hash_equals($_SESSION['csrf_token'], $token)) {
            throw new RuntimeException('Sesi tidak valid. Muat ulang halaman.');
        }

        $jumlah = filter_var(
            $_POST['jumlah'] ?? 1,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1, 'max_range' => 100]]
        );

        if ($jumlah === false) {
            throw new RuntimeException('Jumlah kode harus antara 1 sampai 100.');
        }

        $conn->begin_transaction();

        $stmt = $conn->prepare("
            INSERT INTO kode_cash_pesanan (kode_cash, admin_id)
            VALUES (?, ?)
        ");

        $generatedCodes = [];

        for ($i = 0; $i < $jumlah; $i++) {
            $created = false;

            for ($attempt = 0; $attempt < 5; $attempt++) {
                $code = 'LDY-' . strtoupper(bin2hex(random_bytes(4)));

                try {
                    $stmt->bind_param("si", $code, $userId);
                    $stmt->execute();

                    $generatedCodes[] = $code;
                    $created = true;
                    break;
                } catch (mysqli_sql_exception $e) {
                    if ((int) $e->getCode() !== 1062) {
                        throw $e;
                    }
                }
            }

            if (!$created) {
                throw new RuntimeException('Gagal membuat kode unik. Silakan coba lagi.');
            }
        }

        $stmt->close();
        $conn->commit();

        $success = 'Berhasil membuat ' . count($generatedCodes) . ' kode Cash.';
        $_SESSION['generated_cash_codes'] = $generatedCodes;
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

    } catch (Throwable $e) {
        try {
            $conn->rollback();
        } catch (Throwable $ignored) {
        }

        $error = $e instanceof RuntimeException
            ? $e->getMessage()
            : 'Gagal membuat kode Cash.';

        error_log('[GENERATE CASH CODE] ' . $e->getMessage());
    }
}

$generatedCodes = $_SESSION['generated_cash_codes'] ?? [];
unset($_SESSION['generated_cash_codes']);

$result = $conn->query("
    SELECT
        kode_cash,
        status,
        created_at,
        digunakan_pada,
        user_id
    FROM kode_cash_pesanan
    ORDER BY id DESC
    LIMIT 100
");

?>

<!DOCTYPE html>
<html lang="id">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Kode Cash - LaundryIndo</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">

    <!-- CSS DASHBOARD -->
    <link rel="stylesheet" href="home.css?v=<?= filemtime(__DIR__ . '/home.css') ?>">

    <!-- CSS KHUSUS CASH -->
    <link rel="stylesheet" href="cash.css?v=<?= filemtime(__DIR__ . '/cash.css') ?>">
</head>

<body>

    <!-- NAVBAR -->

    <header class="navbar">

        <div class="nav-left">

            <button type="button" class="hamburger" id="hamburger" aria-label="Buka menu" aria-expanded="false">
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
                    <h4><?= e($username) ?></h4>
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

            <a href="cash.php" class="menu-item active">
                <svg viewBox="0 0 24 24">
                    <rect x="2" y="5" width="20" height="14" rx="2" />
                    <path d="M2 10h20" />
                    <path d="M6 15h4" />
                    <circle cx="17" cy="15" r="1.5" />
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

            <a href="profile.php" class="menu-item">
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

        <!-- PAGE HEADING -->

        <div class="page-heading">

            <div>
                <h1>Pembayaran</h1>
                <p>Kelola kode pembayaran tunai pelanggan LaundryIndo.</p>
            </div>

            <div class="date-label">
                <?= date('d M Y') ?>
            </div>

        </div>


        <!-- HERO -->

        <section class="cash-hero">

            <div class="cash-hero-content">

                <span class="cash-hero-tag">
                    ✨ CASH PAYMENT MANAGEMENT
                </span>

                <h2>Kelola Pembayaran<br>Cash Lebih Mudah!</h2>

                <p>
                    Buat kode pembayaran tunai untuk pelanggan.
                    Berikan kode setelah pembayaran diterima oleh kasir
                    agar pelanggan dapat menyelesaikan transaksi.
                </p>

            </div>

            <div class="cash-hero-icon">
                <svg viewBox="0 0 24 24">
                    <rect x="2" y="5" width="20" height="14" rx="2" />
                    <path d="M2 10h20" />
                    <path d="M6 15h4" />
                    <circle cx="17" cy="15" r="1.5" />
                </svg>
            </div>

        </section>


        <!-- NOTIFIKASI -->

        <?php if ($success !== ''): ?>

            <div class="cash-alert success-alert">
                <div class="alert-icon">
                    <svg viewBox="0 0 24 24">
                        <path d="m5 12 4 4L19 6" />
                    </svg>
                </div>

                <div>
                    <strong>Berhasil!</strong>
                    <p><?= e($success) ?></p>
                </div>
            </div>

        <?php endif; ?>


        <?php if ($error !== ''): ?>

            <div class="cash-alert error-alert">
                <div class="alert-icon">
                    <svg viewBox="0 0 24 24">
                        <path d="M12 9v4" />
                        <path d="M12 17h.01" />
                        <circle cx="12" cy="12" r="9" />
                    </svg>
                </div>

                <div>
                    <strong>Terjadi Kesalahan</strong>
                    <p><?= e($error) ?></p>
                </div>
            </div>

        <?php endif; ?>


        <!-- FORM BUAT KODE -->

        <div class="section-heading">
            <h2>Buat Kode Pembayaran</h2>
        </div>

        <section class="cash-form-card">

            <div class="cash-card-heading">

                <div class="cash-heading-icon">
                    <svg viewBox="0 0 24 24">
                        <path d="M12 5v14" />
                        <path d="M5 12h14" />
                    </svg>
                </div>

                <div>
                    <h3>Generate Kode Cash</h3>
                    <p>Buat kode pembayaran baru untuk pelanggan.</p>
                </div>

            </div>

            <form method="POST" class="cash-form">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= e($_SESSION['csrf_token']) ?>"
                >

                <div class="form-group">

                    <label for="jumlah">
                        Jumlah Kode yang Ingin Dibuat
                    </label>

                    <input
                        type="number"
                        name="jumlah"
                        id="jumlah"
                        min="1"
                        max="100"
                        value="1"
                        required
                    >

                    <small>
                        Kamu dapat membuat maksimal 100 kode dalam satu kali proses.
                    </small>

                </div>

                <button type="submit" class="generate-button">
                    <svg viewBox="0 0 24 24">
                        <path d="M12 5v14" />
                        <path d="M5 12h14" />
                    </svg>
                    Buat Kode Cash
                </button>

            </form>

        </section>


        <!-- KODE YANG BARU DIBUAT -->

        <?php if (!empty($generatedCodes)): ?>

            <div class="section-heading generated-heading">
                <h2>Kode yang Baru Dibuat</h2>
            </div>

            <section class="generated-card">

                <div class="generated-info">
                    <div class="generated-icon">
                        <svg viewBox="0 0 24 24">
                            <path d="m5 12 4 4L19 6" />
                        </svg>
                    </div>

                    <div>
                        <h3>Kode Berhasil Dibuat</h3>
                        <p>Salin kode dan berikan kepada pelanggan setelah pembayaran tunai diterima.</p>
                    </div>
                </div>

                <div class="codes">

                    <?php foreach ($generatedCodes as $code): ?>

                        <div class="code-item">

                            <span class="code-value"><?= e($code) ?></span>

                            <button
                                type="button"
                                class="copy-button"
                                data-code="<?= e($code) ?>"
                            >
                                <svg viewBox="0 0 24 24">
                                    <rect x="8" y="8" width="12" height="12" rx="2" />
                                    <path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3" />
                                </svg>
                                <span>Salin</span>
                            </button>

                        </div>

                    <?php endforeach; ?>

                </div>

            </section>

        <?php endif; ?>


        <!-- RIWAYAT KODE -->

        <div class="section-heading history-heading">

            <div>
                <h2>Riwayat Kode Cash</h2>
                <p>Daftar 100 kode pembayaran terbaru.</p>
            </div>

        </div>

        <section class="cash-history-card">

            <div class="history-table-wrapper">

                <table class="cash-table">

                    <thead>
                        <tr>
                            <th>Kode Cash</th>
                            <th>Status</th>
                            <th>Dibuat</th>
                            <th>Digunakan</th>
                            <th>User ID</th>
                        </tr>
                    </thead>

                    <tbody>

                        <?php if ($result->num_rows === 0): ?>

                            <tr>
                                <td colspan="5" class="empty-cell">

                                    <div class="cash-empty">

                                        <div class="cash-empty-icon">
                                            <svg viewBox="0 0 24 24">
                                                <rect x="2" y="5" width="20" height="14" rx="2" />
                                                <path d="M2 10h20" />
                                            </svg>
                                        </div>

                                        <h3>Belum Ada Kode Cash</h3>

                                        <p>
                                            Kode pembayaran yang dibuat akan muncul di sini.
                                        </p>

                                    </div>

                                </td>
                            </tr>

                        <?php else: ?>

                            <?php while ($row = $result->fetch_assoc()): ?>

                                <tr>

                                    <td>
                                        <strong class="history-code">
                                            <?= e($row['kode_cash']) ?>
                                        </strong>
                                    </td>

                                    <td>

                                        <span class="cash-status <?= $row['status'] === 'tersedia' ? 'available' : 'used' ?>">

                                            <?php if ($row['status'] === 'tersedia'): ?>
                                                <span class="status-dot"></span>
                                                Tersedia
                                            <?php else: ?>
                                                <span class="status-dot"></span>
                                                <?= e(ucfirst($row['status'])) ?>
                                            <?php endif; ?>

                                        </span>

                                    </td>

                                    <td>
                                        <?= e($row['created_at']) ?>
                                    </td>

                                    <td>
                                        <?= e($row['digunakan_pada'] ?? '-') ?>
                                    </td>

                                    <td>
                                        <?= e((string) ($row['user_id'] ?? '-')) ?>
                                    </td>

                                </tr>

                            <?php endwhile; ?>

                        <?php endif; ?>

                    </tbody>

                </table>

            </div>

        </section>


        <!-- FOOTER -->

        <footer class="footer">
            © <?= date('Y') ?> LaundryIndo.
        </footer>

    </main>


    <!-- JAVASCRIPT -->

    <script>
        // HAMBURGER SIDEBAR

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


        // SALIN KODE CASH

        document.querySelectorAll('.copy-button').forEach(function(button) {

            button.addEventListener('click', async function() {

                const code = this.dataset.code;
                const textElement = this.querySelector('span');
                const originalText = 'Salin';

                try {

                    await navigator.clipboard.writeText(code);

                    textElement.textContent = 'Tersalin';
                    this.classList.add('copied');

                    setTimeout(() => {
                        textElement.textContent = originalText;
                        this.classList.remove('copied');
                    }, 1800);

                } catch (error) {

                    const textarea = document.createElement('textarea');
                    textarea.value = code;

                    document.body.appendChild(textarea);
                    textarea.select();

                    document.execCommand('copy');
                    textarea.remove();

                    textElement.textContent = 'Tersalin';
                    this.classList.add('copied');

                    setTimeout(() => {
                        textElement.textContent = originalText;
                        this.classList.remove('copied');
                    }, 1800);

                }

            });

        });
    </script>

</body>

</html>