<?php

declare(strict_types=1);

session_start();

if (!isset($_SESSION['user_id'])) {
    header("Location: ../auth/masuk.php");
    exit;
}

require_once __DIR__ . '/../koneksi/koneksi.php';

date_default_timezone_set('Asia/Jakarta');

// ==========================================
// FUNGSI ESCAPE
// ==========================================

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

// ==========================================
// CEK ROLE ADMIN
// ==========================================

$userId = (int) $_SESSION['user_id'];

if ($userId < 1) {
    session_unset();
    session_destroy();

    header("Location: ../auth/masuk.php");
    exit;
}

$stmtRole = $conn->prepare("
    SELECT id, username, role
    FROM users
    WHERE id = ?
    LIMIT 1
");

$stmtRole->bind_param("i", $userId);
$stmtRole->execute();

$adminData = $stmtRole->get_result()->fetch_assoc();
$stmtRole->close();

if (!$adminData) {
    session_unset();
    session_destroy();

    header("Location: ../auth/masuk.php");
    exit;
}

if ($adminData['role'] === 'user') {
    header("Location: ../pengguna/home.php");
    exit;
}

if ($adminData['role'] !== 'admin') {
    session_unset();
    session_destroy();

    header("Location: ../auth/masuk.php");
    exit;
}

$username = $adminData['username'];
$initial = strtoupper(substr($username, 0, 1));

// ==========================================
// CSRF TOKEN
// ==========================================

if (empty($_SESSION['csrf_pembayaran'])) {
    $_SESSION['csrf_pembayaran'] = bin2hex(random_bytes(32));
}

$csrfToken = $_SESSION['csrf_pembayaran'];

// ==========================================
// FLASH MESSAGE
// ==========================================

$successMessage = '';
$errorMessage = '';

// ==========================================
// PROSES VERIFIKASI PEMBAYARAN
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = (string) ($_POST['csrf_token'] ?? '');
    $paymentId = (int) ($_POST['payment_id'] ?? 0);
    $action = (string) ($_POST['action'] ?? '');
    $reason = trim((string) ($_POST['catatan_admin'] ?? ''));

    if (!hash_equals($csrfToken, $token)) {

        $errorMessage = 'Permintaan tidak valid. Silakan muat ulang halaman.';

    } elseif ($paymentId < 1) {

        $errorMessage = 'Data pembayaran tidak valid.';

    } elseif (!in_array($action, ['approve', 'reject'], true)) {

        $errorMessage = 'Aksi pembayaran tidak valid.';

    } elseif ($action === 'reject' && $reason === '') {

        $errorMessage = 'Alasan penolakan wajib diisi.';

    } elseif (mb_strlen($reason) > 2000) {

        $errorMessage = 'Alasan penolakan maksimal 2.000 karakter.';

    } else {

        try {

            $conn->begin_transaction();

            // Kunci pembayaran agar tidak diproses bersamaan.

            $stmtPayment = $conn->prepare("
                SELECT
                    id,
                    pesanan_id,
                    status_verifikasi
                FROM pembayaran_pesanan
                WHERE id = ?
                LIMIT 1
                FOR UPDATE
            ");

            $stmtPayment->bind_param("i", $paymentId);
            $stmtPayment->execute();

            $payment = $stmtPayment->get_result()->fetch_assoc();

            $stmtPayment->close();

            if (!$payment) {
                throw new Exception('Data pembayaran tidak ditemukan.');
            }

            if ($payment['status_verifikasi'] !== 'menunggu_verifikasi') {
                throw new Exception('Pembayaran ini sudah diverifikasi sebelumnya.');
            }

            $pesananId = (int) $payment['pesanan_id'];

            // Kunci pesanan.

            $stmtOrder = $conn->prepare("
                SELECT id, status, status_pembayaran
                FROM pesanan
                WHERE id = ?
                LIMIT 1
                FOR UPDATE
            ");

            $stmtOrder->bind_param("i", $pesananId);
            $stmtOrder->execute();

            $order = $stmtOrder->get_result()->fetch_assoc();

            $stmtOrder->close();

            if (!$order) {
                throw new Exception('Data pesanan tidak ditemukan.');
            }

            if ($action === 'approve') {

                // ======================================
                // TERIMA PEMBAYARAN
                // ======================================

                $statusVerifikasi = 'lunas';
                $statusPembayaran = 'lunas';

                $catatan = null;

                $stmtUpdatePayment = $conn->prepare("
                    UPDATE pembayaran_pesanan
                    SET
                        status_verifikasi = ?,
                        catatan_admin = ?,
                        admin_id = ?,
                        verified_at = NOW()
                    WHERE id = ?
                    AND status_verifikasi = 'menunggu_verifikasi'
                ");

                $stmtUpdatePayment->bind_param(
                    "ssii",
                    $statusVerifikasi,
                    $catatan,
                    $userId,
                    $paymentId
                );

                $stmtUpdatePayment->execute();

                if ($stmtUpdatePayment->affected_rows !== 1) {
                    $stmtUpdatePayment->close();
                    throw new Exception('Pembayaran gagal diperbarui.');
                }

                $stmtUpdatePayment->close();

                // Pesanan mulai diproses setelah pembayaran diterima.

                if ($order['status'] === 'menunggu_pembayaran') {

                    $newOrderStatus = 'diproses';

                    $stmtUpdateOrder = $conn->prepare("
                        UPDATE pesanan
                        SET
                            status_pembayaran = ?,
                            status = ?
                        WHERE id = ?
                    ");

                    $stmtUpdateOrder->bind_param(
                        "ssi",
                        $statusPembayaran,
                        $newOrderStatus,
                        $pesananId
                    );

                } else {

                    $stmtUpdateOrder = $conn->prepare("
                        UPDATE pesanan
                        SET status_pembayaran = ?
                        WHERE id = ?
                    ");

                    $stmtUpdateOrder->bind_param(
                        "si",
                        $statusPembayaran,
                        $pesananId
                    );
                }

                $stmtUpdateOrder->execute();
                $stmtUpdateOrder->close();

                $successMessage = 'Pembayaran berhasil diterima. Status pembayaran menjadi lunas.';

            } else {

                // ======================================
                // TOLAK PEMBAYARAN
                // ======================================

                $statusVerifikasi = 'ditolak';
                $statusPembayaran = 'gagal';
                $statusPesanan = 'dibatalkan';

                $stmtUpdatePayment = $conn->prepare("
                    UPDATE pembayaran_pesanan
                    SET
                        status_verifikasi = ?,
                        catatan_admin = ?,
                        admin_id = ?,
                        verified_at = NOW()
                    WHERE id = ?
                    AND status_verifikasi = 'menunggu_verifikasi'
                ");

                $stmtUpdatePayment->bind_param(
                    "ssii",
                    $statusVerifikasi,
                    $reason,
                    $userId,
                    $paymentId
                );

                $stmtUpdatePayment->execute();

                if ($stmtUpdatePayment->affected_rows !== 1) {
                    $stmtUpdatePayment->close();
                    throw new Exception('Pembayaran gagal diperbarui.');
                }

                $stmtUpdatePayment->close();

                // ======================================
                // BATALKAN PESANAN
                // ======================================

                $stmtUpdateOrder = $conn->prepare("
                    UPDATE pesanan
                    SET
                        status_pembayaran = ?,
                        status = ?
                    WHERE id = ?
                ");

                $stmtUpdateOrder->bind_param(
                    "ssi",
                    $statusPembayaran,
                    $statusPesanan,
                    $pesananId
                );

                $stmtUpdateOrder->execute();

                if ($stmtUpdateOrder->affected_rows < 0) {
                    $stmtUpdateOrder->close();
                    throw new Exception('Status pesanan gagal diperbarui.');
                }

                $stmtUpdateOrder->close();

                $successMessage = 'Pembayaran berhasil ditolak. Pesanan telah dibatalkan dan alasan penolakan telah disimpan.';
            }

            $conn->commit();

        } catch (Throwable $e) {

            $conn->rollback();

            $errorMessage = $e->getMessage();
        }
    }

    $_SESSION['pembayaran_flash'] = [
        'success' => $successMessage,
        'error' => $errorMessage
    ];

    header("Location: pembayaran.php");
    exit;
}

// ==========================================
// AMBIL FLASH MESSAGE
// ==========================================

if (isset($_SESSION['pembayaran_flash'])) {

    $flash = $_SESSION['pembayaran_flash'];

    $successMessage = (string) ($flash['success'] ?? '');
    $errorMessage = (string) ($flash['error'] ?? '');

    unset($_SESSION['pembayaran_flash']);
}

// ==========================================
// FILTER PEMBAYARAN
// ==========================================

$allowedFilters = [
    'semua',
    'menunggu_verifikasi',
    'lunas',
    'ditolak',
    'belum_dibayar'
];

$filter = (string) ($_GET['status'] ?? 'menunggu_verifikasi');

if (!in_array($filter, $allowedFilters, true)) {
    $filter = 'menunggu_verifikasi';
}

// ==========================================
// STATISTIK PEMBAYARAN
// ==========================================

$stats = [
    'total' => 0,
    'menunggu' => 0,
    'lunas' => 0,
    'ditolak' => 0
];

$resultStats = $conn->query("
    SELECT
        COUNT(*) AS total,
        SUM(status_verifikasi = 'menunggu_verifikasi') AS menunggu,
        SUM(status_verifikasi = 'lunas') AS lunas,
        SUM(status_verifikasi = 'ditolak') AS ditolak
    FROM pembayaran_pesanan
");

if ($resultStats) {

    $dataStats = $resultStats->fetch_assoc();

    $stats['total'] = (int) ($dataStats['total'] ?? 0);
    $stats['menunggu'] = (int) ($dataStats['menunggu'] ?? 0);
    $stats['lunas'] = (int) ($dataStats['lunas'] ?? 0);
    $stats['ditolak'] = (int) ($dataStats['ditolak'] ?? 0);
}

// ==========================================
// AMBIL DATA PEMBAYARAN
// ==========================================

$payments = [];

$sql = "
    SELECT
        pp.id AS payment_id,
        pp.pesanan_id,
        pp.kode_cash,
        pp.uang_diterima,
        pp.kembalian,
        pp.bukti_transfer,
        pp.status_verifikasi,
        pp.catatan_admin,
        pp.verified_at,
        pp.created_at AS payment_created,

        p.kode_pesanan,
        p.layanan,
        p.berat,
        p.total_harga,
        p.diskon,
        p.nomor_hp,
        p.metode_pembayaran,
        p.status AS status_pesanan,
        p.status_pembayaran,
        p.created_at AS order_created,

        u.username

    FROM pembayaran_pesanan pp

    INNER JOIN pesanan p
        ON p.id = pp.pesanan_id

    LEFT JOIN users u
        ON u.id = p.user_id
";

if ($filter !== 'semua') {

    $sql .= "
        WHERE pp.status_verifikasi = ?
    ";
}

$sql .= "
    ORDER BY
        CASE
            WHEN pp.status_verifikasi = 'menunggu_verifikasi' THEN 0
            ELSE 1
        END,
        pp.created_at DESC
    LIMIT 100
";

if ($filter !== 'semua') {

    $stmtPayments = $conn->prepare($sql);
    $stmtPayments->bind_param("s", $filter);
    $stmtPayments->execute();

    $resultPayments = $stmtPayments->get_result();

} else {

    $resultPayments = $conn->query($sql);
}

if ($resultPayments) {

    while ($row = $resultPayments->fetch_assoc()) {
        $payments[] = $row;
    }
}

if ($filter !== 'semua' && isset($stmtPayments)) {
    $stmtPayments->close();
}

// ==========================================
// FORMAT STATUS
// ==========================================

function statusLabel(string $status): string
{
    $labels = [
        'belum_dibayar' => 'Belum Dibayar',
        'menunggu_verifikasi' => 'Menunggu Verifikasi',
        'lunas' => 'Lunas',
        'ditolak' => 'Ditolak',
        'gagal' => 'Gagal',
        'dikembalikan' => 'Dikembalikan'
    ];

    return $labels[$status] ?? ucfirst(str_replace('_', ' ', $status));
}

function statusClass(string $status): string
{
    $classes = [
        'belum_dibayar' => 'status-muted',
        'menunggu_verifikasi' => 'status-warning',
        'lunas' => 'status-success',
        'ditolak' => 'status-danger',
        'gagal' => 'status-danger',
        'dikembalikan' => 'status-muted'
    ];

    return $classes[$status] ?? 'status-muted';
}

// ==========================================
// URL BUKTI PEMBAYARAN
// ==========================================

function proofUrl(?string $path): string
{
    $path = trim((string) $path);

    if ($path === '') {
        return '';
    }

    // Izinkan URL HTTPS yang tersimpan di database.

    if (filter_var($path, FILTER_VALIDATE_URL)) {

        if (strtolower((string) parse_url($path, PHP_URL_SCHEME)) !== 'https') {
            return '';
        }

        return $path;
    }

    // Normalisasi path lokal.

    $path = str_replace('\\', '/', $path);

    // Hilangkan slash di awal agar path relatif.

    $path = ltrim($path, '/');

    // Tolak path yang tidak aman.

    if (
        str_contains($path, '..') ||
        preg_match('/[\x00-\x1F]/', $path)
    ) {
        return '';
    }

    // Jika database sudah menyimpan folder pengguna/,
    // jangan tambahkan folder pengguna lagi.

    if (str_starts_with($path, 'pengguna/')) {
        return '../' . $path;
    }

    // Jika database hanya menyimpan uploads/...
    // tambahkan folder pengguna.

    return '../pengguna/' . $path;
}

?>

<!DOCTYPE html>
<html lang="id">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Pembayaran - LaundryIndo Admin</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">

    <link rel="stylesheet" href="home.css?v=<?= filemtime(__DIR__ . '/home.css') ?>">
    <link rel="stylesheet" href="pembayaran.css?v=<?= filemtime(__DIR__ . '/pembayaran.css') ?>">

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
                aria-expanded="false"
            >
                <span></span>
                <span></span>
                <span></span>
            </button>

            <div class="brand-logo">
                <svg width="23" height="23" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M20 8.5 12 4 4 8.5V20h16V8.5Z"/>
                    <path d="M9 20v-6h6v6"/>
                    <path d="m8 8 4 2 4-2"/>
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

    <!-- OVERLAY -->

    <div class="sidebar-overlay" id="sidebarOverlay"></div>

    <!-- SIDEBAR -->

    <aside class="sidebar" id="sidebar">

        <div class="sidebar-label">MENU ADMIN</div>

        <nav class="menu-list">

            <a href="home.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <path d="m3 10 9-7 9 7"/>
                    <path d="M5 9v11h14V9"/>
                    <path d="M9 20v-7h6v7"/>
                </svg>
                <span>Home</span>
            </a>

            <a href="pesanan.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <path d="M8 4H5a2 2 0 0 0-2 2v3"/>
                    <path d="M16 4h3a2 2 0 0 1 2 2v3"/>
                    <path d="M8 20H5a2 2 0 0 1-2-2v-3"/>
                    <path d="M16 20h3a2 2 0 0 0 2-2v-3"/>
                    <path d="m9 12 2 2 4-4"/>
                </svg>
                <span>Pesanan</span>
            </a>

            <a href="pembayaran.php" class="menu-item active">
                <svg viewBox="0 0 24 24">
                    <rect x="3" y="5" width="18" height="14" rx="2"/>
                    <path d="M3 10h18"/>
                    <path d="M7 15h4"/>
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
                    <path d="M20.5 13.5 13 21l-10-10V3h8l9.5 9.5a1.4 1.4 0 0 1 0 2Z"/>
                    <circle cx="7.5" cy="7.5" r="1"/>
                    <path d="m10 14 4-4"/>
                    <path d="M10 10h.01M14 14h.01"/>
                </svg>
                <span>Voucher Diskon</span>
            </a>

            <a href="harga.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <path d="M12 2v20"/>
                    <path d="M17 5H9.5a3.5 3.5 0 0 0 0 7H14a3.5 3.5 0 0 1 0 7H6"/>
                </svg>
                <span>Harga Layanan</span>
            </a>

            <a href="laporan.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <path d="M4 3h16v18H4z"/>
                    <path d="M8 8h8M8 12h8M8 16h5"/>
                </svg>
                <span>Laporan</span>
            </a>

            <a href="profile.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <circle cx="12" cy="8" r="4"/>
                    <path d="M4 21a8 8 0 0 1 16 0"/>
                </svg>
                <span>Profile</span>
            </a>

        </nav>

        <div class="sidebar-bottom">

            <a href="../logout/logout.php" class="logout-link">
                <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M10 17l5-5-5-5"/>
                    <path d="M15 12H3"/>
                    <path d="M12 3h7a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-7"/>
                </svg>
                <span>Keluar</span>
            </a>

        </div>

    </aside>

    <!-- MAIN CONTENT -->

    <main class="main-content">

        <div class="page-heading">

            <div>
                <h1>Pembayaran</h1>
                <p>Periksa bukti pembayaran dan verifikasi transaksi pelanggan.</p>
            </div>

            <div class="date-label">
                <?= date('d M Y') ?>
            </div>

        </div>

        <!-- FLASH MESSAGE -->

        <?php if ($successMessage !== ''): ?>

            <div class="alert alert-success">
                <span class="alert-icon">✓</span>
                <?= e($successMessage) ?>
            </div>

        <?php endif; ?>

        <?php if ($errorMessage !== ''): ?>

            <div class="alert alert-danger">
                <span class="alert-icon">!</span>
                <?= e($errorMessage) ?>
            </div>

        <?php endif; ?>

        <!-- HERO -->

        <section class="payment-hero">

            <div class="payment-hero-content">

                <span class="payment-hero-tag">
                    PAYMENT MANAGEMENT
                </span>

                <h2>Verifikasi Pembayaran<br>Pelanggan</h2>

                <p>
                    Periksa bukti transfer pelanggan dengan teliti.
                    Terima pembayaran yang valid atau berikan alasan
                    jika pembayaran harus ditolak.
                </p>

            </div>

            <div class="payment-hero-icon">
                <svg viewBox="0 0 24 24">
                    <rect x="3" y="5" width="18" height="14" rx="2"/>
                    <path d="M3 10h18"/>
                    <path d="m8 15 2 2 5-5"/>
                </svg>
            </div>

        </section>

        <!-- STATISTIK -->

        <div class="section-heading">
            <h2>Ringkasan Pembayaran</h2>
        </div>

        <section class="payment-stats">

            <div class="payment-stat-card">

                <div class="payment-stat-top">
                    <div class="payment-stat-icon icon-blue">
                        <svg viewBox="0 0 24 24">
                            <rect x="3" y="4" width="18" height="16" rx="2"/>
                            <path d="M7 9h10M7 13h6"/>
                        </svg>
                    </div>

                    <span>Total Pembayaran</span>
                </div>

                <h3><?= number_format($stats['total'], 0, ',', '.') ?></h3>
                <p>Seluruh data pembayaran</p>

            </div>

            <div class="payment-stat-card">

                <div class="payment-stat-top">
                    <div class="payment-stat-icon icon-orange">
                        <svg viewBox="0 0 24 24">
                            <circle cx="12" cy="12" r="9"/>
                            <path d="M12 7v5l3 2"/>
                        </svg>
                    </div>

                    <span>Menunggu Verifikasi</span>
                </div>

                <h3><?= number_format($stats['menunggu'], 0, ',', '.') ?></h3>
                <p>Perlu diperiksa admin</p>

            </div>

            <div class="payment-stat-card">

                <div class="payment-stat-top">
                    <div class="payment-stat-icon icon-green">
                        <svg viewBox="0 0 24 24">
                            <path d="m5 12 4 4L19 6"/>
                        </svg>
                    </div>

                    <span>Pembayaran Lunas</span>
                </div>

                <h3><?= number_format($stats['lunas'], 0, ',', '.') ?></h3>
                <p>Berhasil diverifikasi</p>

            </div>

            <div class="payment-stat-card">

                <div class="payment-stat-top">
                    <div class="payment-stat-icon icon-red">
                        <svg viewBox="0 0 24 24">
                            <path d="m6 6 12 12M18 6 6 18"/>
                        </svg>
                    </div>

                    <span>Pembayaran Ditolak</span>
                </div>

                <h3><?= number_format($stats['ditolak'], 0, ',', '.') ?></h3>
                <p>Pembayaran tidak valid</p>

            </div>

        </section>

        <!-- FILTER -->

        <div class="section-heading payment-heading">

            <div>
                <h2>Daftar Pembayaran</h2>
                <p class="section-description">
                    Maksimal 100 transaksi terbaru ditampilkan.
                </p>
            </div>

        </div>

        <div class="payment-filter">

            <a href="?status=menunggu_verifikasi"
               class="<?= $filter === 'menunggu_verifikasi' ? 'active' : '' ?>">
                Menunggu
                <span><?= number_format($stats['menunggu']) ?></span>
            </a>

            <a href="?status=semua"
               class="<?= $filter === 'semua' ? 'active' : '' ?>">
                Semua
            </a>

            <a href="?status=lunas"
               class="<?= $filter === 'lunas' ? 'active' : '' ?>">
                Lunas
            </a>

            <a href="?status=ditolak"
               class="<?= $filter === 'ditolak' ? 'active' : '' ?>">
                Ditolak
            </a>

            <a href="?status=belum_dibayar"
               class="<?= $filter === 'belum_dibayar' ? 'active' : '' ?>">
                Belum Dibayar
            </a>

        </div>

        <!-- TABEL -->

        <section class="payment-table-card">

            <?php if (count($payments) > 0): ?>

                <div class="payment-table-wrapper">

                    <table class="payment-table">

                        <thead>

                            <tr>
                                <th>Kode Pesanan</th>
                                <th>Pelanggan</th>
                                <th>Metode</th>
                                <th>Total Tagihan</th>
                                <th>Status</th>
                                <th>Tanggal</th>
                                <th>Aksi</th>
                            </tr>

                        </thead>

                        <tbody>

                            <?php foreach ($payments as $payment): ?>

                                <?php
                                    $proof = proofUrl($payment['bukti_transfer'] ?? '');

                                    $isPending = $payment['status_verifikasi'] === 'menunggu_verifikasi';

                                    $detail = [
                                        'payment_id' => (int) $payment['payment_id'],
                                        'kode_pesanan' => $payment['kode_pesanan'],
                                        'username' => $payment['username'] ?? 'Pengguna',
                                        'nomor_hp' => $payment['nomor_hp'],
                                        'layanan' => $payment['layanan'],
                                        'berat' => number_format((float) $payment['berat'], 2, ',', '.'),
                                        'metode' => $payment['metode_pembayaran'] ?? '-',
                                        'total' => 'Rp' . number_format((int) $payment['total_harga'], 0, ',', '.'),
                                        'diskon' => 'Rp' . number_format((int) $payment['diskon'], 0, ',', '.'),
                                        'status' => statusLabel($payment['status_verifikasi']),
                                        'catatan' => $payment['catatan_admin'] ?? '',
                                        'bukti' => $proof,
                                        'kode_cash' => $payment['kode_cash'] ?? '',
                                        'uang_diterima' => $payment['uang_diterima'] !== null
                                            ? 'Rp' . number_format((int) $payment['uang_diterima'], 0, ',', '.')
                                            : '-',
                                        'kembalian' => $payment['kembalian'] !== null
                                            ? 'Rp' . number_format((int) $payment['kembalian'], 0, ',', '.')
                                            : '-',
                                        'tanggal' => date('d/m/Y H:i', strtotime($payment['payment_created']))
                                    ];
                                ?>

                                <tr>

                                    <td>
                                        <strong class="payment-code">
                                            <?= e($payment['kode_pesanan']) ?>
                                        </strong>
                                    </td>

                                    <td>
                                        <span class="customer-name">
                                            <?= e($payment['username'] ?? 'Pengguna') ?>
                                        </span>
                                        <small class="customer-phone">
                                            <?= e($payment['nomor_hp']) ?>
                                        </small>
                                    </td>

                                    <td>
                                        <?= e($payment['metode_pembayaran'] ?? '-') ?>
                                    </td>

                                    <td>
                                        <strong class="payment-price">
                                            Rp<?= number_format((int) $payment['total_harga'], 0, ',', '.') ?>
                                        </strong>
                                    </td>

                                    <td>
                                        <span class="payment-status <?= e(statusClass($payment['status_verifikasi'])) ?>">
                                            <?= e(statusLabel($payment['status_verifikasi'])) ?>
                                        </span>
                                    </td>

                                    <td>
                                        <?= date('d/m/Y H:i', strtotime($payment['payment_created'])) ?>
                                    </td>

                                    <td>

                                        <button
                                            type="button"
                                            class="detail-button"
                                            data-payment="<?= e(json_encode($detail, JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_TAG | JSON_HEX_AMP) ?: '{}') ?>"
                                        >
                                            Detail
                                        </button>

                                    </td>

                                </tr>

                            <?php endforeach; ?>

                        </tbody>

                    </table>

                </div>

            <?php else: ?>

                <div class="payment-empty">

                    <div class="payment-empty-icon">
                        <svg viewBox="0 0 24 24">
                            <rect x="3" y="5" width="18" height="14" rx="2"/>
                            <path d="M3 10h18"/>
                            <path d="M8 15h4"/>
                        </svg>
                    </div>

                    <h3>Belum Ada Pembayaran</h3>

                    <p>
                        Data pembayaran akan muncul di halaman ini
                        setelah pelanggan melakukan pembayaran.
                    </p>

                </div>

            <?php endif; ?>

        </section>

        <footer class="footer">
            © <?= date('Y') ?> LaundryIndo.
        </footer>

    </main>

    <!-- MODAL DETAIL PEMBAYARAN -->

    <div class="payment-modal-overlay" id="paymentModal">

        <div class="payment-modal">

            <div class="modal-header">

                <div>
                    <span class="modal-label">PAYMENT DETAIL</span>
                    <h2>Detail Pembayaran</h2>
                    <p id="modalKodePesanan">-</p>
                </div>

                <button type="button" class="modal-close" id="closeModal">
                    &times;
                </button>

            </div>

            <div class="modal-body">

                <div class="detail-section">

                    <h3>Informasi Pelanggan</h3>

                    <div class="detail-grid">

                        <div class="detail-item">
                            <span>Nama Pelanggan</span>
                            <strong id="detailUsername">-</strong>
                        </div>

                        <div class="detail-item">
                            <span>Nomor HP</span>
                            <strong id="detailNomor">-</strong>
                        </div>

                        <div class="detail-item">
                            <span>Layanan</span>
                            <strong id="detailLayanan">-</strong>
                        </div>

                        <div class="detail-item">
                            <span>Berat</span>
                            <strong id="detailBerat">-</strong>
                        </div>

                    </div>

                </div>

                <div class="detail-section">

                    <h3>Informasi Pembayaran</h3>

                    <div class="detail-grid">

                        <div class="detail-item">
                            <span>Metode Pembayaran</span>
                            <strong id="detailMetode">-</strong>
                        </div>

                        <div class="detail-item">
                            <span>Total Tagihan</span>
                            <strong id="detailTotal" class="detail-total">-</strong>
                        </div>

                        <div class="detail-item">
                            <span>Diskon</span>
                            <strong id="detailDiskon">-</strong>
                        </div>

                        <div class="detail-item">
                            <span>Tanggal Pembayaran</span>
                            <strong id="detailTanggal">-</strong>
                        </div>

                        <div class="detail-item" id="cashCodeWrapper" hidden>
                            <span>Kode Cash</span>
                            <strong id="detailCashCode">-</strong>
                        </div>

                        <div class="detail-item" id="cashReceivedWrapper" hidden>
                            <span>Uang Diterima</span>
                            <strong id="detailCashReceived">-</strong>
                        </div>

                        <div class="detail-item" id="cashChangeWrapper" hidden>
                            <span>Kembalian</span>
                            <strong id="detailCashChange">-</strong>
                        </div>

                    </div>

                </div>

                <div class="detail-section">

                    <h3>Bukti Pembayaran</h3>

                    <div id="proofContainer" class="proof-container">

                        <p class="proof-empty">
                            Tidak ada bukti transfer.
                        </p>

                    </div>

                </div>

                <div class="previous-reason" id="previousReason" hidden>

                    <h3>Alasan Penolakan Sebelumnya</h3>

                    <p id="previousReasonText"></p>

                </div>

                <!-- FORM VERIFIKASI -->

                <div class="verification-section" id="verificationSection">

                    <h3>Verifikasi Pembayaran</h3>

                    <p>
                        Periksa bukti pembayaran sebelum menentukan keputusan.
                    </p>

                    <form method="POST" id="verificationForm">

                        <input
                            type="hidden"
                            name="csrf_token"
                            value="<?= e($csrfToken) ?>"
                        >

                        <input
                            type="hidden"
                            name="payment_id"
                            id="formPaymentId"
                            value=""
                        >

                        <div class="reject-field" id="rejectField" hidden>

                            <label for="catatanAdmin">
                                Alasan Penolakan
                                <span>*</span>
                            </label>

                            <textarea
                                name="catatan_admin"
                                id="catatanAdmin"
                                rows="3"
                                maxlength="2000"
                                placeholder="Contoh: Bukti transfer tidak sesuai dengan nominal tagihan."
                            ></textarea>

                            <small>
                                Alasan ini akan tersimpan dan dapat ditampilkan kepada pelanggan.
                            </small>

                        </div>

                        <div class="verification-actions">

                            <button
                                type="submit"
                                name="action"
                                value="reject"
                                class="reject-button"
                                id="rejectButton"
                            >
                                <svg viewBox="0 0 24 24">
                                    <path d="m6 6 12 12M18 6 6 18"/>
                                </svg>
                                Tolak Pembayaran
                            </button>

                            <button
                                type="submit"
                                name="action"
                                value="approve"
                                class="approve-button"
                                id="approveButton"
                            >
                                <svg viewBox="0 0 24 24">
                                    <path d="m5 12 4 4L19 6"/>
                                </svg>
                                Terima Pembayaran
                            </button>

                        </div>

                    </form>

                </div>

            </div>

        </div>

    </div>

    <!-- JAVASCRIPT -->

    <script>
        // ======================================
        // SIDEBAR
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

        window.addEventListener('resize', function() {
            if (window.innerWidth > 700) {
                closeSidebar();
            }
        });

        // ======================================
        // MODAL PEMBAYARAN
        // ======================================

        const modal = document.getElementById('paymentModal');
        const closeModalButton = document.getElementById('closeModal');

        const verificationSection = document.getElementById('verificationSection');
        const rejectField = document.getElementById('rejectField');

        const rejectButton = document.getElementById('rejectButton');
        const approveButton = document.getElementById('approveButton');

        const catatanAdmin = document.getElementById('catatanAdmin');

        function setText(id, value) {
            document.getElementById(id).textContent = value || '-';
        }

        function openPaymentDetail(data) {

            setText('modalKodePesanan', data.kode_pesanan);

            setText('detailUsername', data.username);
            setText('detailNomor', data.nomor_hp);
            setText('detailLayanan', data.layanan);
            setText('detailBerat', data.berat + ' kg');

            setText('detailMetode', data.metode);
            setText('detailTotal', data.total);
            setText('detailDiskon', data.diskon);
            setText('detailTanggal', data.tanggal);

            setText('detailCashCode', data.kode_cash);
            setText('detailCashReceived', data.uang_diterima);
            setText('detailCashChange', data.kembalian);

            document.getElementById('formPaymentId').value = data.payment_id;

            // INFORMASI CASH

            const isCash = String(data.metode).toLowerCase().includes('cash');

            document.getElementById('cashCodeWrapper').hidden =
                !isCash || !data.kode_cash;

            document.getElementById('cashReceivedWrapper').hidden =
                !isCash || data.uang_diterima === '-';

            document.getElementById('cashChangeWrapper').hidden =
                !isCash || data.kembalian === '-';

            // BUKTI TRANSFER

            const proofContainer = document.getElementById('proofContainer');

            proofContainer.replaceChildren();

            if (data.bukti) {

                const image = document.createElement('img');

                image.src = data.bukti;
                image.alt = 'Bukti pembayaran pelanggan';
                image.className = 'proof-image';

                image.addEventListener('error', function() {
                    proofContainer.replaceChildren();

                    const message = document.createElement('p');
                    message.className = 'proof-empty';
                    message.textContent = 'Bukti pembayaran tidak dapat ditampilkan.';

                    proofContainer.appendChild(message);
                });

                image.addEventListener('click', function() {
                    window.open(data.bukti, '_blank', 'noopener,noreferrer');
                });

                proofContainer.appendChild(image);

                const caption = document.createElement('p');
                caption.className = 'proof-caption';
                caption.textContent = 'Klik gambar untuk melihat ukuran penuh.';

                proofContainer.appendChild(caption);

            } else {

                const message = document.createElement('p');

                message.className = 'proof-empty';
                message.textContent = 'Tidak ada bukti transfer.';

                proofContainer.appendChild(message);
            }

            // ALASAN PENOLAKAN SEBELUMNYA

            const previousReason = document.getElementById('previousReason');

            if (data.catatan) {

                previousReason.hidden = false;

                setText('previousReasonText', data.catatan);

            } else {

                previousReason.hidden = true;
                setText('previousReasonText', '');
            }

            // TAMPILKAN TOMBOL HANYA JIKA MENUNGGU VERIFIKASI

            const isPending = data.status === 'Menunggu Verifikasi';

            verificationSection.hidden = !isPending;

            rejectField.hidden = true;
            catatanAdmin.required = false;
            catatanAdmin.value = '';

            rejectButton.classList.remove('selected');
            approveButton.classList.remove('selected');

            modal.classList.add('show');
            document.body.classList.add('modal-open');
        }

        function closePaymentModal() {
            modal.classList.remove('show');
            document.body.classList.remove('modal-open');

            rejectField.hidden = true;
            catatanAdmin.required = false;
            catatanAdmin.value = '';
        }

        document.querySelectorAll('.detail-button').forEach(function(button) {

            button.addEventListener('click', function() {

                try {

                    const data = JSON.parse(this.dataset.payment);

                    openPaymentDetail(data);

                } catch (error) {

                    alert('Gagal membaca detail pembayaran.');

                }

            });

        });

        closeModalButton.addEventListener('click', closePaymentModal);

        modal.addEventListener('click', function(event) {

            if (event.target === modal) {
                closePaymentModal();
            }

        });

        document.addEventListener('keydown', function(event) {

            if (event.key === 'Escape') {
                closePaymentModal();
                closeSidebar();
            }

        });

        // ======================================
        // PILIH TOLAK
        // ======================================

        rejectButton.addEventListener('click', function(event) {

            if (rejectField.hidden) {

                event.preventDefault();

                rejectField.hidden = false;
                catatanAdmin.required = true;

                rejectButton.classList.add('selected');
                approveButton.classList.remove('selected');

                catatanAdmin.focus();

                return;
            }

            if (!catatanAdmin.value.trim()) {

                event.preventDefault();

                alert('Silakan masukkan alasan penolakan.');

                catatanAdmin.focus();

                return;
            }

            if (!confirm('Yakin ingin menolak pembayaran dan membatalkan pesanan ini?')) {
                event.preventDefault();
            }

        });

        // ======================================
        // PILIH TERIMA
        // ======================================

        approveButton.addEventListener('click', function(event) {

            if (!confirm('Yakin ingin menerima pembayaran ini?')) {
                event.preventDefault();
                return;
            }

        });

    </script>

</body>

</html>