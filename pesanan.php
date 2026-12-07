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
// FUNGSI
// ==========================================

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

function statusLabel(string $status): string
{
    $labels = [
        'menunggu_konfirmasi' => 'Menunggu Konfirmasi',
        'diproses' => 'Diproses',
        'dicuci' => 'Dicuci',
        'dikeringkan' => 'Dikeringkan',
        'disetrika' => 'Disetrika',
        'siap_diambil' => 'Siap Diambil',
        'selesai' => 'Selesai',
        'dibatalkan' => 'Dibatalkan'
    ];

    return $labels[$status] ?? ucfirst(str_replace('_', ' ', $status));
}

function statusClass(string $status): string
{
    if ($status === 'selesai') {
        return 'status-success';
    }

    if ($status === 'dibatalkan') {
        return 'status-danger';
    }

    if ($status === 'menunggu_konfirmasi') {
        return 'status-warning';
    }

    if ($status === 'siap_diambil') {
        return 'status-ready';
    }

    return 'status-process';
}

function paymentLabel(string $status): string
{
    $labels = [
        'belum_dibayar' => 'Belum Dibayar',
        'menunggu_verifikasi' => 'Menunggu Verifikasi',
        'lunas' => 'Lunas',
        'gagal' => 'Gagal',
        'dikembalikan' => 'Dikembalikan'
    ];

    return $labels[$status] ?? ucfirst(str_replace('_', ' ', $status));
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
// TOKEN CSRF
// ==========================================

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$csrfToken = $_SESSION['csrf_token'];

// ==========================================
// DAFTAR STATUS
// MENUNGGU PEMBAYARAN DIHAPUS
// ==========================================

$availableStatuses = [
    'menunggu_konfirmasi',
    'diproses',
    'dicuci',
    'dikeringkan',
    'disetrika',
    'siap_diambil',
    'selesai',
    'dibatalkan'
];

// ==========================================
// UPDATE STATUS PESANAN
// HANYA PESANAN YANG SUDAH LUNAS
// ==========================================

$flashMessage = '';
$flashType = 'success';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $postedToken = (string) ($_POST['csrf_token'] ?? '');

    if (!hash_equals($csrfToken, $postedToken)) {

        $flashMessage = 'Permintaan tidak valid. Silakan muat ulang halaman.';
        $flashType = 'error';
    } else {

        $orderId = filter_var(
            $_POST['order_id'] ?? null,
            FILTER_VALIDATE_INT
        );

        $newStatus = (string) ($_POST['status'] ?? '');

        if (!$orderId || $orderId < 1) {

            $flashMessage = 'Pesanan tidak valid.';
            $flashType = 'error';
        } elseif (!in_array($newStatus, $availableStatuses, true)) {

            $flashMessage = 'Status pesanan tidak valid.';
            $flashType = 'error';
        } else {

            $stmtUpdate = $conn->prepare("
                UPDATE pesanan
                SET status = ?
                WHERE id = ?
                AND status_pembayaran = 'lunas'
                LIMIT 1
            ");

            $stmtUpdate->bind_param(
                "si",
                $newStatus,
                $orderId
            );

            if ($stmtUpdate->execute()) {

                if ($stmtUpdate->affected_rows > 0) {
                    $flashMessage = 'Status pesanan berhasil diperbarui.';
                } else {
                    $stmtCheck = $conn->prepare("
                        SELECT id, status
                        FROM pesanan
                        WHERE id = ?
                        AND status_pembayaran = 'lunas'
                        LIMIT 1
                    ");

                    $stmtCheck->bind_param("i", $orderId);
                    $stmtCheck->execute();

                    $existingOrder = $stmtCheck->get_result()->fetch_assoc();
                    $stmtCheck->close();

                    if ($existingOrder) {
                        $flashMessage = 'Status pesanan tidak berubah.';
                    } else {
                        $flashMessage = 'Pesanan tidak ditemukan atau belum lunas.';
                        $flashType = 'error';
                    }
                }
            } else {

                $flashMessage = 'Gagal memperbarui status pesanan.';
                $flashType = 'error';
            }

            $stmtUpdate->close();
        }
    }

    $_SESSION['order_flash'] = [
        'message' => $flashMessage,
        'type' => $flashType
    ];

    $redirectParams = [];

    if (!empty($_GET['search'])) {
        $redirectParams['search'] = (string) $_GET['search'];
    }

    if (!empty($_GET['status'])) {
        $redirectParams['status'] = (string) $_GET['status'];
    }

    if (!empty($_GET['page'])) {
        $redirectParams['page'] = (int) $_GET['page'];
    }

    $redirectUrl = 'pesanan.php';

    if ($redirectParams) {
        $redirectUrl .= '?' . http_build_query($redirectParams);
    }

    header("Location: " . $redirectUrl);
    exit;
}

// ==========================================
// NOTIFIKASI
// ==========================================

if (isset($_SESSION['order_flash'])) {
    $flashMessage = $_SESSION['order_flash']['message'];
    $flashType = $_SESSION['order_flash']['type'];

    unset($_SESSION['order_flash']);
}

// ==========================================
// PENCARIAN DAN FILTER
// ==========================================

$search = trim((string) ($_GET['search'] ?? ''));
$filterStatus = trim((string) ($_GET['status'] ?? ''));

if (!in_array($filterStatus, $availableStatuses, true)) {
    $filterStatus = '';
}

$page = max(1, (int) ($_GET['page'] ?? 1));
$perPage = 10;
$offset = ($page - 1) * $perPage;

// HANYA PESANAN LUNAS YANG DITAMPILKAN

$where = ["p.status_pembayaran = 'lunas'"];
$params = [];
$types = '';

if ($search !== '') {
    $where[] = "(p.kode_pesanan LIKE ? OR u.username LIKE ?)";

    $searchLike = '%' . $search . '%';

    $params[] = $searchLike;
    $params[] = $searchLike;

    $types .= 'ss';
}

if ($filterStatus !== '') {
    $where[] = "p.status = ?";

    $params[] = $filterStatus;
    $types .= 's';
}

$whereSql = 'WHERE ' . implode(' AND ', $where);

// ==========================================
// FUNGSI BIND PARAMETER DINAMIS
// ==========================================

function bindDynamicParams(mysqli_stmt $stmt, string $types, array &$params): void
{
    if ($types === '') {
        return;
    }

    $bindValues = [];
    $bindValues[] = $types;

    foreach ($params as $key => $value) {
        $bindValues[] = &$params[$key];
    }

    call_user_func_array([$stmt, 'bind_param'], $bindValues);
}

// ==========================================
// HITUNG TOTAL PESANAN
// HANYA PESANAN LUNAS
// ==========================================

$sqlCount = "
    SELECT COUNT(*) AS total
    FROM pesanan p
    LEFT JOIN users u ON u.id = p.user_id
    $whereSql
";

$stmtCount = $conn->prepare($sqlCount);

$countParams = $params;

bindDynamicParams($stmtCount, $types, $countParams);

$stmtCount->execute();

$countResult = $stmtCount->get_result()->fetch_assoc();

$totalOrders = (int) ($countResult['total'] ?? 0);

$stmtCount->close();

$totalPages = max(1, (int) ceil($totalOrders / $perPage));

if ($page > $totalPages) {
    $page = $totalPages;
    $offset = ($page - 1) * $perPage;
}

// ==========================================
// AMBIL DATA PESANAN
// HANYA PESANAN LUNAS
// ==========================================

$orders = [];

$sqlOrders = "
    SELECT
        p.id,
        p.kode_pesanan,
        p.user_id,
        u.username,
        p.nomor_hp,
        p.layanan,
        p.berat,
        p.harga_per_kg,
        p.total_harga,
        p.tanggal_pengambilan,
        p.alamat,
        p.catatan,
        p.status,
        p.metode_pembayaran,
        p.status_pembayaran,
        p.created_at,
        p.updated_at
    FROM pesanan p
    LEFT JOIN users u ON u.id = p.user_id
    $whereSql
    ORDER BY
        CASE
            WHEN p.status = 'menunggu_konfirmasi' THEN 0
            ELSE 1
        END,
        p.created_at DESC
    LIMIT ? OFFSET ?
";

$stmtOrders = $conn->prepare($sqlOrders);

$orderParams = $params;
$orderTypes = $types . 'ii';

$orderParams[] = $perPage;
$orderParams[] = $offset;

bindDynamicParams($stmtOrders, $orderTypes, $orderParams);

$stmtOrders->execute();

$resultOrders = $stmtOrders->get_result();

while ($row = $resultOrders->fetch_assoc()) {
    $orders[] = $row;
}

$stmtOrders->close();

// ==========================================
// STATISTIK
// HANYA PESANAN LUNAS
// ==========================================

$orderStats = [
    'total' => 0,
    'waiting' => 0,
    'process' => 0,
    'completed' => 0
];

$resultStats = $conn->query("
    SELECT
        COUNT(*) AS total,
        SUM(status = 'menunggu_konfirmasi') AS waiting,
        SUM(status IN (
            'diproses',
            'dicuci',
            'dikeringkan',
            'disetrika'
        )) AS process,
        SUM(status = 'selesai') AS completed
    FROM pesanan
    WHERE status_pembayaran = 'lunas'
");

if ($resultStats) {
    $statData = $resultStats->fetch_assoc();

    $orderStats['total'] = (int) ($statData['total'] ?? 0);
    $orderStats['waiting'] = (int) ($statData['waiting'] ?? 0);
    $orderStats['process'] = (int) ($statData['process'] ?? 0);
    $orderStats['completed'] = (int) ($statData['completed'] ?? 0);
}

// ==========================================
// URL PAGINATION
// ==========================================

function pageUrl(int $page, string $search, string $status): string
{
    $params = ['page' => $page];

    if ($search !== '') {
        $params['search'] = $search;
    }

    if ($status !== '') {
        $params['status'] = $status;
    }

    return 'pesanan.php?' . http_build_query($params);
}

?>

<!DOCTYPE html>
<html lang="id">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Pesanan - LaundryIndo Admin</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">

    <link rel="stylesheet" href="home.css?v=<?= filemtime(__DIR__ . '/home.css') ?>">
    <link rel="stylesheet" href="pesanan.css?v=<?= filemtime(__DIR__ . '/pesanan.css') ?>">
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

    <!-- OVERLAY -->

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

            <a href="pesanan.php" class="menu-item active">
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

        <div class="page-heading">

            <div>
                <h1>Pesanan</h1>
                <p>Kelola dan perbarui status pesanan pelanggan.</p>
            </div>

            <div class="date-label">
                <?= date('d M Y') ?>
            </div>

        </div>

        <!-- HERO -->

        <section class="hero">

            <div class="hero-content">

                <span class="hero-tag">
                    ✨ MANAJEMEN PESANAN
                </span>

                <h2>Kelola Pesanan<br>Pelanggan!</h2>

                <p>
                    Periksa pesanan baru, konfirmasi pemesanan,
                    dan perbarui proses laundry hingga selesai.
                </p>

            </div>

            <div class="hero-icon">
                <svg viewBox="0 0 24 24">
                    <path d="M4 4h16v16H4z" />
                    <path d="M8 8h8M8 12h8M8 16h5" />
                </svg>
            </div>

        </section>

        <!-- NOTIFIKASI -->

        <?php if ($flashMessage !== ''): ?>

            <div class="flash-message <?= $flashType === 'error' ? 'flash-error' : 'flash-success' ?>">
                <?= e($flashMessage) ?>
            </div>

        <?php endif; ?>

        <!-- STATISTIK -->

        <div class="section-heading">
            <h2>Ringkasan Pesanan</h2>
        </div>

        <section class="stats-grid">

            <div class="stat-card">
                <div class="stat-top">
                    <div class="stat-icon icon-blue">
                        <svg viewBox="0 0 24 24">
                            <path d="M4 4h16v16H4z" />
                            <path d="M8 8h8M8 12h8M8 16h5" />
                        </svg>
                    </div>
                    <span class="stat-label">Semua Pesanan</span>
                </div>

                <h3><?= number_format($orderStats['total'], 0, ',', '.') ?></h3>
                <p>Total seluruh pesanan pelanggan</p>
            </div>

            <div class="stat-card">
                <div class="stat-top">
                    <div class="stat-icon icon-orange">
                        <svg viewBox="0 0 24 24">
                            <circle cx="12" cy="12" r="9" />
                            <path d="M12 7v5l3 2" />
                        </svg>
                    </div>
                    <span class="stat-label">Menunggu Konfirmasi</span>
                </div>

                <h3><?= number_format($orderStats['waiting'], 0, ',', '.') ?></h3>
                <p>Pesanan yang perlu diperiksa</p>
            </div>

            <div class="stat-card">
                <div class="stat-top">
                    <div class="stat-icon icon-purple">
                        <svg viewBox="0 0 24 24">
                            <path d="M4 12h16" />
                            <path d="m13 5 7 7-7 7" />
                            <path d="M4 5v14" />
                        </svg>
                    </div>
                    <span class="stat-label">Sedang Diproses</span>
                </div>

                <h3><?= number_format($orderStats['process'], 0, ',', '.') ?></h3>
                <p>Pesanan dalam proses laundry</p>
            </div>

            <div class="stat-card">
                <div class="stat-top">
                    <div class="stat-icon icon-green">
                        <svg viewBox="0 0 24 24">
                            <path d="m5 12 4 4L19 6" />
                        </svg>
                    </div>
                    <span class="stat-label">Pesanan Selesai</span>
                </div>

                <h3><?= number_format($orderStats['completed'], 0, ',', '.') ?></h3>
                <p>Pesanan yang sudah selesai</p>
            </div>

        </section>

        <!-- FILTER DAN PENCARIAN -->

        <div class="section-heading order-heading">
            <h2>Daftar Pesanan</h2>
            <span class="order-total">
                <?= number_format($totalOrders, 0, ',', '.') ?> pesanan ditemukan
            </span>
        </div>

        <section class="filter-card">

            <form method="GET" action="pesanan.php" class="filter-form">

                <div class="search-box">
                    <svg viewBox="0 0 24 24">
                        <circle cx="11" cy="11" r="7" />
                        <path d="m16 16 4 4" />
                    </svg>

                    <input
                        type="search"
                        name="search"
                        placeholder="Cari kode pesanan atau pelanggan..."
                        value="<?= e($search) ?>">
                </div>

                <select name="status" class="filter-select">
                    <option value="">Semua Status</option>

                    <?php foreach ($availableStatuses as $statusOption): ?>
                        <option
                            value="<?= e($statusOption) ?>"
                            <?= $filterStatus === $statusOption ? 'selected' : '' ?>>
                            <?= e(statusLabel($statusOption)) ?>
                        </option>
                    <?php endforeach; ?>
                </select>

                <button type="submit" class="filter-button">
                    Cari Pesanan
                </button>

                <?php if ($search !== '' || $filterStatus !== ''): ?>
                    <a href="pesanan.php" class="reset-button">
                        Reset
                    </a>
                <?php endif; ?>

            </form>

        </section>

        <!-- DAFTAR PESANAN -->

        <section class="table-card">

            <?php if (count($orders) > 0): ?>

                <div class="table-wrapper">

                    <table class="orders-table">

                        <thead>
                            <tr>
                                <th>Kode Pesanan</th>
                                <th>Pelanggan</th>
                                <th>Layanan</th>
                                <th>Berat</th>
                                <th>Total Harga</th>
                                <th>Status Laundry</th>
                                <th>Pembayaran</th>
                                <th>Tanggal</th>
                                <th>Ubah Status</th>
                            </tr>
                        </thead>

                        <tbody>

                            <?php foreach ($orders as $order): ?>

                                <tr>

                                    <td>
                                        <strong class="order-code">
                                            <?= e($order['kode_pesanan']) ?>
                                        </strong>

                                        <details class="order-details">
                                            <summary>Detail pesanan</summary>

                                            <div class="details-content">

                                                <p>
                                                    <strong>Alamat:</strong><br>
                                                    <?= nl2br(e((string) $order['alamat'])) ?>
                                                </p>

                                                <p>
                                                    <strong>Nomor HP:</strong><br>
                                                    <?= e((string) $order['nomor_hp']) ?>
                                                </p>

                                                <p>
                                                    <strong>Tanggal pengambilan:</strong><br>
                                                    <?= e(date('d/m/Y', strtotime($order['tanggal_pengambilan']))) ?>
                                                </p>

                                                <p>
                                                    <strong>Harga per kg:</strong><br>
                                                    Rp<?= number_format((int) $order['harga_per_kg'], 0, ',', '.') ?>
                                                </p>

                                                <p>
                                                    <strong>Metode pembayaran:</strong><br>
                                                    <?= e($order['metode_pembayaran'] ?: '-') ?>
                                                </p>

                                                <p>
                                                    <strong>Catatan:</strong><br>
                                                    <?= e($order['catatan'] ?: '-') ?>
                                                </p>

                                                <p>
                                                    <strong>Dibuat:</strong><br>
                                                    <?= e(date('d/m/Y H:i', strtotime($order['created_at']))) ?>
                                                </p>

                                            </div>
                                        </details>
                                    </td>

                                    <td>
                                        <?= e($order['username'] ?? 'Pengguna') ?>
                                    </td>

                                    <td>
                                        <?= e($order['layanan']) ?>
                                    </td>

                                    <td>
                                        <?= number_format((float) $order['berat'], 1, ',', '.') ?> kg
                                    </td>

                                    <td>
                                        <strong>
                                            Rp<?= number_format((int) $order['total_harga'], 0, ',', '.') ?>
                                        </strong>
                                    </td>

                                    <td>
                                        <span class="status-badge <?= e(statusClass($order['status'])) ?>">
                                            <?= e(statusLabel($order['status'])) ?>
                                        </span>
                                    </td>

                                    <td>
                                        <span class="payment-status">
                                            <?= e(paymentLabel($order['status_pembayaran'])) ?>
                                        </span>
                                    </td>

                                    <td>
                                        <?= e(date('d/m/Y', strtotime($order['created_at']))) ?>
                                    </td>

                                    <td>

                                        <form
                                            method="POST"
                                            action="<?= e(pageUrl($page, $search, $filterStatus)) ?>"
                                            class="status-form"
                                            data-phone="<?= e((string) $order['nomor_hp']) ?>"
                                            data-code="<?= e($order['kode_pesanan']) ?>"
                                            data-customer="<?= e($order['username'] ?? 'Pelanggan') ?>"
                                            data-service="<?= e($order['layanan']) ?>"
                                            data-weight="<?= number_format((float) $order['berat'], 1, ',', '.') ?>"
                                            data-total="<?= number_format((int) $order['total_harga'], 0, ',', '.') ?>"
                                        >

                                            <input
                                                type="hidden"
                                                name="csrf_token"
                                                value="<?= e($csrfToken) ?>">

                                            <input
                                                type="hidden"
                                                name="order_id"
                                                value="<?= (int) $order['id'] ?>">

                                            <select name="status" class="status-select">

                                                <?php foreach ($availableStatuses as $statusOption): ?>

                                                    <option
                                                        value="<?= e($statusOption) ?>"
                                                        <?= $order['status'] === $statusOption ? 'selected' : '' ?>>
                                                        <?= e(statusLabel($statusOption)) ?>
                                                    </option>

                                                <?php endforeach; ?>

                                            </select>

                                            <button type="submit" class="save-status-button">
                                                Simpan
                                            </button>

                                        </form>

                                    </td>

                                </tr>

                            <?php endforeach; ?>

                        </tbody>

                    </table>

                </div>

            <?php else: ?>

                <div class="empty-orders">

                    <div class="empty-icon">
                        <svg viewBox="0 0 24 24">
                            <path d="M4 8h16v12H4z" />
                            <path d="M4 8l3-4h10l3 4" />
                            <path d="M9 13h6" />
                        </svg>
                    </div>

                    <h3>Pesanan Tidak Ditemukan</h3>

                    <p>
                        Belum ada pesanan lunas yang sesuai dengan pencarian atau filter kamu.
                    </p>

                </div>

            <?php endif; ?>

        </section>

        <!-- PAGINATION -->

        <?php if ($totalPages > 1): ?>

            <div class="pagination">

                <?php if ($page > 1): ?>
                    <a href="<?= e(pageUrl($page - 1, $search, $filterStatus)) ?>" class="page-link">
                        &larr; Sebelumnya
                    </a>
                <?php else: ?>
                    <span class="page-link disabled">
                        &larr; Sebelumnya
                    </span>
                <?php endif; ?>

                <span class="page-info">
                    Halaman <?= $page ?> dari <?= $totalPages ?>
                </span>

                <?php if ($page < $totalPages): ?>
                    <a href="<?= e(pageUrl($page + 1, $search, $filterStatus)) ?>" class="page-link">
                        Selanjutnya &rarr;
                    </a>
                <?php else: ?>
                    <span class="page-link disabled">
                        Selanjutnya &rarr;
                    </span>
                <?php endif; ?>

            </div>

        <?php endif; ?>

        <footer class="footer">
            © <?= date('Y') ?> LaundryIndo.
        </footer>

    </main>

    <!-- POPUP WHATSAPP -->

    <div class="wa-modal" id="waModal">

        <div class="wa-modal-content">

            <div class="wa-modal-icon">
                <svg viewBox="0 0 24 24">
                    <path d="M21 11.5a8.4 8.4 0 0 1-12.5 7.3L3 20l1.2-5.2A8.4 8.4 0 1 1 21 11.5Z"/>
                    <path d="M9 9a5 5 0 0 0 6 6"/>
                </svg>
            </div>

            <h3>Pesanan Siap Diambil!</h3>

            <p class="wa-description">
                Pesanan akan diubah menjadi siap diambil.
                Apakah kamu ingin mengirim notifikasi WhatsApp kepada pelanggan?
            </p>

            <div class="wa-order-info">

                <div>
                    <span>Kode Pesanan</span>
                    <strong id="waCode">-</strong>
                </div>

                <div>
                    <span>Nama Pelanggan</span>
                    <strong id="waCustomer">-</strong>
                </div>

                <div>
                    <span>Nomor WhatsApp</span>
                    <strong id="waPhone">-</strong>
                </div>

                <div>
                    <span>Layanan</span>
                    <strong id="waService">-</strong>
                </div>

                <div>
                    <span>Berat</span>
                    <strong id="waWeight">-</strong>
                </div>

                <div>
                    <span>Total Harga</span>
                    <strong id="waTotal">-</strong>
                </div>

            </div>

            <div class="wa-modal-actions">

                <button type="button" class="wa-send-button" id="waSend">
                    Kirim WhatsApp
                </button>

                <button type="button" class="wa-save-button" id="waSave">
                    Simpan Tanpa WhatsApp
                </button>

                <button type="button" class="wa-cancel-button" id="waCancel">
                    Batalkan
                </button>

            </div>

        </div>

    </div>

    <!-- JAVASCRIPT HAMBURGER DAN WHATSAPP -->

    <script>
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

        // ==========================================
        // POPUP WHATSAPP
        // ==========================================

        const waModal = document.getElementById('waModal');

        const waSend = document.getElementById('waSend');
        const waSave = document.getElementById('waSave');
        const waCancel = document.getElementById('waCancel');

        let activeOrderForm = null;

        // NORMALISASI NOMOR WHATSAPP

        function normalizeWhatsApp(number) {

            let phone = String(number || '').replace(/\D/g, '');

            if (phone.startsWith('0')) {
                phone = '62' + phone.substring(1);
            } else if (phone.startsWith('8')) {
                phone = '62' + phone;
            }

            return phone;
        }

        // MEMBUAT PESAN WHATSAPP

        function createWhatsAppMessage(form) {

            const code = form.dataset.code;
            const customer = form.dataset.customer;
            const service = form.dataset.service;
            const weight = form.dataset.weight;
            const total = form.dataset.total;

            return `Halo, Kak ${customer}! 👋

Kami dari LaundryIndo ingin menginformasikan bahwa pesanan laundry Anda sudah selesai diproses dan sekarang SIAP DIAMBIL.

Detail Pesanan:

Kode Pesanan: ${code}
Layanan: ${service}
Berat: ${weight} kg
Total Harga: Rp${total}
Status: Siap Diambil

Silakan datang ke LaundryIndo untuk mengambil pesanan Anda.

Terima kasih telah menggunakan layanan LaundryIndo! 😊`;
        }

        // TAMPILKAN POPUP

        function openWhatsAppPopup(form) {

            activeOrderForm = form;

            const phone = form.dataset.phone;
            const normalizedPhone = normalizeWhatsApp(phone);

            document.getElementById('waCode').textContent =
                form.dataset.code;

            document.getElementById('waCustomer').textContent =
                form.dataset.customer;

            document.getElementById('waPhone').textContent =
                phone || 'Nomor tidak tersedia';

            document.getElementById('waService').textContent =
                form.dataset.service;

            document.getElementById('waWeight').textContent =
                form.dataset.weight + ' kg';

            document.getElementById('waTotal').textContent =
                'Rp' + form.dataset.total;

            const validPhone = /^62\d{8,13}$/.test(normalizedPhone);

            waSend.disabled = !validPhone;
            waSend.style.opacity = validPhone ? '1' : '.5';
            waSend.style.cursor = validPhone ? 'pointer' : 'not-allowed';

            waModal.classList.add('show');
            document.body.style.overflow = 'hidden';
        }

        // TUTUP POPUP

        function closeWhatsAppPopup() {

            waModal.classList.remove('show');
            document.body.style.overflow = '';

            activeOrderForm = null;
        }

        // CEK FORM STATUS

        document.querySelectorAll('.status-form').forEach(function(form) {

            form.addEventListener('submit', function(event) {

                const selectedStatus = form.querySelector('[name="status"]').value;

                if (selectedStatus === 'siap_diambil') {

                    event.preventDefault();

                    openWhatsAppPopup(form);

                    return;
                }

                if (!confirm('Apakah kamu yakin ingin mengubah status pesanan ini?')) {
                    event.preventDefault();
                }

            });

        });

        // KIRIM WHATSAPP

        waSend.addEventListener('click', function() {

            if (!activeOrderForm) return;

            const phone = normalizeWhatsApp(activeOrderForm.dataset.phone);

            if (!/^62\d{8,13}$/.test(phone)) {
                alert('Nomor WhatsApp pelanggan tidak valid.');
                return;
            }

            const message = createWhatsAppMessage(activeOrderForm);

            const whatsappURL =
                'https://wa.me/' + phone + '?text=' + encodeURIComponent(message);

            // BUKA WHATSAPP

            window.open(
                whatsappURL,
                '_blank',
                'noopener,noreferrer'
            );

            // SIMPAN STATUS PESANAN

            const form = activeOrderForm;

            closeWhatsAppPopup();

            form.submit();

        });

        // SIMPAN TANPA WHATSAPP

        waSave.addEventListener('click', function() {

            if (!activeOrderForm) return;

            const form = activeOrderForm;

            closeWhatsAppPopup();

            form.submit();

        });

        // BATALKAN

        waCancel.addEventListener('click', function() {
            closeWhatsAppPopup();
        });

        // KLIK DI LUAR POPUP

        waModal.addEventListener('click', function(event) {

            if (event.target === waModal) {
                closeWhatsAppPopup();
            }

        });

        // TOMBOL ESCAPE

        document.addEventListener('keydown', function(event) {

            if (
                event.key === 'Escape' &&
                waModal.classList.contains('show')
            ) {
                closeWhatsAppPopup();
            }

        });

    </script>

</body>

</html>