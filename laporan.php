<?php

declare(strict_types=1);

session_start();

date_default_timezone_set('Asia/Jakarta');

// ==========================================
// CEK LOGIN
// ==========================================

if (
    !isset($_SESSION['user_id']) ||
    !is_numeric($_SESSION['user_id']) ||
    (int) $_SESSION['user_id'] < 1
) {
    header("Location: ../auth/masuk.php");
    exit;
}

require_once __DIR__ . '/../koneksi/koneksi.php';

$userId = (int) $_SESSION['user_id'];

// ==========================================
// FUNGSI
// ==========================================

function e($value): string
{
    return htmlspecialchars(
        (string) ($value ?? ''),
        ENT_QUOTES,
        'UTF-8'
    );
}

function rupiah($value): string
{
    return 'Rp' . number_format((float) $value, 0, ',', '.');
}

function tanggalIndonesia(?string $tanggal, bool $denganJam = false): string
{
    if (!$tanggal) {
        return '-';
    }

    $timestamp = strtotime($tanggal);

    if ($timestamp === false) {
        return '-';
    }

    return date(
        $denganJam ? 'd/m/Y H:i' : 'd/m/Y',
        $timestamp
    );
}

function statusLabel(string $status): string
{
    $labels = [
        'menunggu_konfirmasi' => 'Menunggu Konfirmasi',
        'menunggu_pembayaran' => 'Menunggu Pembayaran',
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

    if (
        $status === 'menunggu_konfirmasi' ||
        $status === 'menunggu_pembayaran'
    ) {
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

function paymentClass(string $status): string
{
    if ($status === 'lunas') {
        return 'status-success';
    }

    if ($status === 'gagal' || $status === 'dikembalikan') {
        return 'status-danger';
    }

    if ($status === 'belum_dibayar') {
        return 'status-warning';
    }

    return 'status-process';
}

function validDate(string $date): bool
{
    if ($date === '') {
        return true;
    }

    $parsed = DateTime::createFromFormat('!Y-m-d', $date);

    return $parsed !== false && $parsed->format('Y-m-d') === $date;
}

function bindParams(
    mysqli_stmt $stmt,
    string $types,
    array &$params
): void {
    if ($types === '') {
        return;
    }

    $bind = [$types];

    foreach ($params as $key => &$value) {
        $bind[] = &$value;
    }

    unset($value);

    call_user_func_array([$stmt, 'bind_param'], $bind);
}

// ==========================================
// CEK ROLE ADMIN
// ==========================================

$stmtRole = $conn->prepare("
    SELECT id, username, role
    FROM users
    WHERE id = ?
    LIMIT 1
");

if (!$stmtRole) {
    die('Gagal memeriksa akun pengguna.');
}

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
// FILTER LAPORAN
// ==========================================

$statusOptions = [
    'menunggu_konfirmasi',
    'menunggu_pembayaran',
    'diproses',
    'dicuci',
    'dikeringkan',
    'disetrika',
    'siap_diambil',
    'selesai',
    'dibatalkan'
];

// BELUM DIBAYAR DAN DIKEMBALIKAN DIHAPUS
$paymentOptions = [
    'menunggu_verifikasi',
    'lunas',
    'gagal'
];

$filterStatus = trim((string) ($_GET['status'] ?? ''));
$filterPembayaran = trim((string) ($_GET['pembayaran'] ?? ''));
$tanggalAwal = trim((string) ($_GET['dari'] ?? ''));
$tanggalAkhir = trim((string) ($_GET['sampai'] ?? ''));

if (!in_array($filterStatus, $statusOptions, true)) {
    $filterStatus = '';
}

if (!in_array($filterPembayaran, $paymentOptions, true)) {
    $filterPembayaran = '';
}

if (!validDate($tanggalAwal)) {
    $tanggalAwal = '';
}

if (!validDate($tanggalAkhir)) {
    $tanggalAkhir = '';
}

if (
    $tanggalAwal !== '' &&
    $tanggalAkhir !== '' &&
    $tanggalAwal > $tanggalAkhir
) {
    $tanggalAkhir = '';
}

// ==========================================
// KONDISI SQL
// ==========================================

$where = [];
$params = [];
$types = '';

if ($filterStatus !== '') {
    $where[] = "p.status = ?";
    $params[] = $filterStatus;
    $types .= 's';
}

if ($filterPembayaran !== '') {
    $where[] = "p.status_pembayaran = ?";
    $params[] = $filterPembayaran;
    $types .= 's';
}

if ($tanggalAwal !== '') {
    $where[] = "p.created_at >= ?";
    $params[] = $tanggalAwal . ' 00:00:00';
    $types .= 's';
}

if ($tanggalAkhir !== '') {
    $where[] = "p.created_at < DATE_ADD(?, INTERVAL 1 DAY)";
    $params[] = $tanggalAkhir;
    $types .= 's';
}

$whereSql = count($where) > 0
    ? 'WHERE ' . implode(' AND ', $where)
    : '';

// ==========================================
// RINGKASAN LAPORAN
// ==========================================

$summary = [
    'total_pesanan' => 0,
    'total_nilai' => 0,
    'pendapatan_lunas' => 0,
    'jumlah_lunas' => 0,
    'jumlah_selesai' => 0,
    'jumlah_dibatalkan' => 0
];

$sqlSummary = "
    SELECT
        COUNT(*) AS total_pesanan,

        COALESCE(SUM(p.total_harga), 0) AS total_nilai,

        COALESCE(
            SUM(
                CASE
                    WHEN p.status_pembayaran = 'lunas'
                    THEN p.total_harga
                    ELSE 0
                END
            ),
            0
        ) AS pendapatan_lunas,

        COALESCE(
            SUM(p.status_pembayaran = 'lunas'),
            0
        ) AS jumlah_lunas,

        COALESCE(
            SUM(p.status = 'selesai'),
            0
        ) AS jumlah_selesai,

        COALESCE(
            SUM(p.status = 'dibatalkan'),
            0
        ) AS jumlah_dibatalkan

    FROM pesanan p
    $whereSql
";

$stmtSummary = $conn->prepare($sqlSummary);

if (!$stmtSummary) {
    die('Gagal mengambil ringkasan laporan.');
}

if ($types !== '') {
    $summaryParams = $params;
    bindParams($stmtSummary, $types, $summaryParams);
}

$stmtSummary->execute();

$summaryData = $stmtSummary->get_result()->fetch_assoc();

if ($summaryData) {
    foreach ($summary as $key => $value) {
        $summary[$key] = (float) ($summaryData[$key] ?? 0);
    }
}

$stmtSummary->close();

// ==========================================
// DETAIL PESANAN
// ==========================================

$orders = [];

$sqlOrders = "
    SELECT
        p.id,
        p.kode_pesanan,
        p.user_id,
        u.username,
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
        p.created_at

    FROM pesanan p

    LEFT JOIN users u
        ON u.id = p.user_id

    $whereSql

    ORDER BY p.created_at DESC
";

$stmtOrders = $conn->prepare($sqlOrders);

if (!$stmtOrders) {
    die('Gagal mengambil detail pesanan.');
}

if ($types !== '') {
    $orderParams = $params;
    bindParams($stmtOrders, $types, $orderParams);
}

$stmtOrders->execute();

$resultOrders = $stmtOrders->get_result();

while ($row = $resultOrders->fetch_assoc()) {
    $orders[] = $row;
}

$stmtOrders->close();

// ==========================================
// INFORMASI FILTER UNTUK CETAK
// ==========================================

$filterDescriptions = [];

if ($filterStatus !== '') {
    $filterDescriptions[] = 'Status: ' . statusLabel($filterStatus);
}

if ($filterPembayaran !== '') {
    $filterDescriptions[] = 'Pembayaran: ' . paymentLabel($filterPembayaran);
}

if ($tanggalAwal !== '') {
    $filterDescriptions[] = 'Dari: ' . tanggalIndonesia($tanggalAwal);
}

if ($tanggalAkhir !== '') {
    $filterDescriptions[] = 'Sampai: ' . tanggalIndonesia($tanggalAkhir);
}

$filterText = count($filterDescriptions) > 0
    ? implode(' | ', $filterDescriptions)
    : 'Semua pesanan';

?>

<!DOCTYPE html>
<html lang="id">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Laporan - LaundryIndo</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

    <link
        href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap"
        rel="stylesheet">

    <link rel="stylesheet" href="home.css?v=<?= filemtime(__DIR__ . '/home.css') ?>">
    <link rel="stylesheet" href="laporan.css?v=<?= filemtime(__DIR__ . '/laporan.css') ?>">
</head>

<body>

    <!-- NAVBAR -->

    <header class="navbar no-print">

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
                <svg
                    width="23"
                    height="23"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="white"
                    stroke-width="1.8"
                    stroke-linecap="round"
                    stroke-linejoin="round">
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

    <div class="sidebar-overlay no-print" id="sidebarOverlay"></div>

    <!-- SIDEBAR -->

    <aside class="sidebar no-print" id="sidebar">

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

            <a href="laporan.php" class="menu-item active">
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

                <svg
                    width="19"
                    height="19"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.8"
                    stroke-linecap="round"
                    stroke-linejoin="round">
                    <path d="M10 17l5-5-5-5" />
                    <path d="M15 12H3" />
                    <path d="M12 3h7a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-7" />
                </svg>

                <span>Keluar</span>

            </a>

        </div>

    </aside>

    <!-- MAIN -->

    <main class="main-content">

        <div class="page-heading no-print">

            <div>
                <h1>Laporan Penjualan</h1>
                <p>Pantau transaksi dan pendapatan LaundryIndo.</p>
            </div>

            <div class="date-label">
                <?= date('d M Y') ?>
            </div>

        </div>

        <!-- JUDUL CETAK -->

        <section class="print-header">

            <div class="print-brand">

                <div class="print-logo">L</div>

                <div>
                    <h1>LaundryIndo</h1>
                    <p>Laporan Transaksi dan Penjualan</p>
                </div>

            </div>

            <div class="print-info">
                <p>Dicetak pada: <?= date('d/m/Y H:i') ?></p>
                <p><?= e($filterText) ?></p>
            </div>

        </section>

        <!-- FILTER -->

        <section class="filter-card no-print">

            <div class="filter-title">

                <div class="filter-icon">
                    <svg viewBox="0 0 24 24">
                        <path d="M4 5h16l-6.5 7.5V19l-3 1v-7.5L4 5Z" />
                    </svg>
                </div>

                <div>
                    <h2>Filter Laporan</h2>
                    <p>Atur data pesanan yang ingin ditampilkan.</p>
                </div>

            </div>

            <form method="GET" action="laporan.php" class="filter-form">

                <div class="filter-field">

                    <label for="status">Status Pesanan</label>

                    <select name="status" id="status">

                        <option value="">Semua Status</option>

                        <?php foreach ($statusOptions as $status): ?>

                            <option
                                value="<?= e($status) ?>"
                                <?= $filterStatus === $status ? 'selected' : '' ?>>
                                <?= e(statusLabel($status)) ?>
                            </option>

                        <?php endforeach; ?>

                    </select>

                </div>

                <div class="filter-field">

                    <label for="pembayaran">Status Pembayaran</label>

                    <select name="pembayaran" id="pembayaran">

                        <option value="">Semua Pembayaran</option>

                        <?php foreach ($paymentOptions as $payment): ?>

                            <option
                                value="<?= e($payment) ?>"
                                <?= $filterPembayaran === $payment ? 'selected' : '' ?>>
                                <?= e(paymentLabel($payment)) ?>
                            </option>

                        <?php endforeach; ?>

                    </select>

                </div>

                <div class="filter-field">

                    <label for="dari">Tanggal Dari</label>

                    <input
                        type="date"
                        name="dari"
                        id="dari"
                        value="<?= e($tanggalAwal) ?>">

                </div>

                <div class="filter-field">

                    <label for="sampai">Tanggal Sampai</label>

                    <input
                        type="date"
                        name="sampai"
                        id="sampai"
                        value="<?= e($tanggalAkhir) ?>">

                </div>

                <div class="filter-actions">

                    <button type="submit" class="btn-filter">

                        <svg viewBox="0 0 24 24">
                            <path d="m20 20-4.5-4.5" />
                            <circle cx="10.5" cy="10.5" r="6.5" />
                        </svg>

                        Terapkan

                    </button>

                    <a href="laporan.php" class="btn-reset">
                        Reset
                    </a>

                </div>

            </form>

        </section>

        <!-- RINGKASAN -->

        <div class="section-heading">
            <h2>Ringkasan Penjualan</h2>
        </div>

        <section class="report-stats">

            <div class="report-stat-card">

                <div class="report-stat-top">

                    <div class="report-stat-icon icon-blue">
                        <svg viewBox="0 0 24 24">
                            <path d="M4 4h16v16H4z" />
                            <path d="M8 8h8M8 12h8M8 16h5" />
                        </svg>
                    </div>

                    <span>Total Pesanan</span>

                </div>

                <h3>
                    <?= number_format((int) $summary['total_pesanan'], 0, ',', '.') ?>
                </h3>

                <p>Jumlah pesanan sesuai filter</p>

            </div>

            <div class="report-stat-card">

                <div class="report-stat-top">

                    <div class="report-stat-icon icon-purple">
                        <svg viewBox="0 0 24 24">
                            <path d="M12 2v20" />
                            <path d="M17 5H9.5a3.5 3.5 0 0 0 0 7H14a3.5 3.5 0 0 1 0 7H6" />
                        </svg>
                    </div>

                    <span>Total Nilai Pesanan</span>

                </div>

                <h3 class="money-value">
                    <?= rupiah($summary['total_nilai']) ?>
                </h3>

                <p>Nilai seluruh pesanan yang ditampilkan</p>

            </div>

            <div class="report-stat-card">

                <div class="report-stat-top">

                    <div class="report-stat-icon icon-green">
                        <svg viewBox="0 0 24 24">
                            <path d="m5 12 4 4L19 6" />
                        </svg>
                    </div>

                    <span>Pendapatan Lunas</span>

                </div>

                <h3 class="money-value">
                    <?= rupiah($summary['pendapatan_lunas']) ?>
                </h3>

                <p>Akumulasi pesanan dengan pembayaran lunas</p>

            </div>

            <div class="report-stat-card">

                <div class="report-stat-top">

                    <div class="report-stat-icon icon-orange">
                        <svg viewBox="0 0 24 24">
                            <circle cx="12" cy="12" r="9" />
                            <path d="M12 7v5l3 2" />
                        </svg>
                    </div>

                    <span>Pesanan Selesai</span>

                </div>

                <h3>
                    <?= number_format((int) $summary['jumlah_selesai'], 0, ',', '.') ?>
                </h3>

                <p>
                    <?= number_format((int) $summary['jumlah_lunas'], 0, ',', '.') ?>
                    pesanan sudah lunas
                </p>

            </div>

        </section>

        <!-- DETAIL PESANAN -->

        <div class="section-heading report-detail-heading">

            <div>
                <h2>Detail Pesanan</h2>
                <p><?= count($orders) ?> data pesanan ditemukan</p>
            </div>

            <div class="print-actions no-print">

                <button
                    type="button"
                    class="btn-print"
                    onclick="window.print()">

                    <svg viewBox="0 0 24 24">
                        <path d="M6 9V3h12v6" />
                        <path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2" />
                        <path d="M6 14h12v7H6z" />
                    </svg>

                    Cetak / Simpan PDF

                </button>

            </div>

        </div>

        <section class="table-card report-table-card">

            <?php if (count($orders) > 0): ?>

                <div class="table-wrapper">

                    <table class="report-table">

                        <thead>

                            <tr>
                                <th>No.</th>
                                <th>Kode Pesanan</th>
                                <th>Pelanggan</th>
                                <th>Layanan</th>
                                <th>Berat</th>
                                <th>Total Harga</th>
                                <th>Pembayaran</th>
                                <th>Status Pesanan</th>
                                <th>Tanggal Pesanan</th>
                            </tr>

                        </thead>

                        <tbody>

                            <?php foreach ($orders as $index => $order): ?>

                                <tr>

                                    <td><?= $index + 1 ?></td>

                                    <td>
                                        <strong class="order-code">
                                            <?= e($order['kode_pesanan']) ?>
                                        </strong>
                                    </td>

                                    <td>
                                        <?= e($order['username'] ?? 'Pengguna') ?>
                                    </td>

                                    <td>
                                        <?= e($order['layanan']) ?>
                                    </td>

                                    <td>
                                        <?= number_format((float) $order['berat'], 1, ',', '.') ?>
                                        kg
                                    </td>

                                    <td>
                                        <strong>
                                            <?= rupiah($order['total_harga']) ?>
                                        </strong>
                                    </td>

                                    <td>
                                        <span class="status-badge <?= e(paymentClass($order['status_pembayaran'])) ?>">
                                            <?= e(paymentLabel($order['status_pembayaran'])) ?>
                                        </span>
                                    </td>

                                    <td>
                                        <span class="status-badge <?= e(statusClass($order['status'])) ?>">
                                            <?= e(statusLabel($order['status'])) ?>
                                        </span>
                                    </td>

                                    <td>
                                        <?= tanggalIndonesia($order['created_at'], true) ?>
                                    </td>

                                </tr>

                            <?php endforeach; ?>

                        </tbody>

                        <tfoot>

                            <tr>
                                <td colspan="5">TOTAL</td>

                                <td colspan="4">
                                    <?= rupiah($summary['total_nilai']) ?>
                                </td>
                            </tr>

                        </tfoot>

                    </table>

                </div>

                <!-- RINCIAN TAMBAHAN UNTUK CETAK -->

                <div class="print-summary">

                    <div>
                        <span>Total Nilai Pesanan</span>
                        <strong><?= rupiah($summary['total_nilai']) ?></strong>
                    </div>

                    <div>
                        <span>Pendapatan Lunas</span>
                        <strong><?= rupiah($summary['pendapatan_lunas']) ?></strong>
                    </div>

                    <div>
                        <span>Jumlah Pesanan</span>
                        <strong>
                            <?= number_format((int) $summary['total_pesanan'], 0, ',', '.') ?>
                        </strong>
                    </div>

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

                    <h3>Data Tidak Ditemukan</h3>

                    <p>
                        Belum ada pesanan yang sesuai dengan filter laporan.
                    </p>

                </div>

            <?php endif; ?>

        </section>

        <footer class="footer no-print">
            © <?= date('Y') ?> LaundryIndo.
        </footer>

        <footer class="print-footer">
            Laporan dibuat oleh <?= e($username) ?>
            · LaundryIndo · <?= date('d/m/Y H:i') ?>
        </footer>

    </main>

    <!-- JAVASCRIPT SIDEBAR -->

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
    </script>

</body>

</html>