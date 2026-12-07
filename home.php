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
// CEK ROLE ADMIN DARI DATABASE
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
// STATISTIK PESANAN
// ==========================================

$stats = [
    'total' => 0,
    'menunggu' => 0,
    'diproses' => 0,
    'selesai' => 0
];

$resultStats = $conn->query("
    SELECT
        COUNT(*) AS total,
        SUM(status = 'menunggu_konfirmasi') AS menunggu,
        SUM(status IN (
            'menunggu_pembayaran',
            'diproses',
            'dicuci',
            'dikeringkan',
            'disetrika'
        )) AS diproses,
        SUM(status = 'selesai') AS selesai
    FROM pesanan
");

if ($resultStats) {
    $dataStats = $resultStats->fetch_assoc();

    $stats['total'] = (int) ($dataStats['total'] ?? 0);
    $stats['menunggu'] = (int) ($dataStats['menunggu'] ?? 0);
    $stats['diproses'] = (int) ($dataStats['diproses'] ?? 0);
    $stats['selesai'] = (int) ($dataStats['selesai'] ?? 0);
}

// ==========================================
// PESANAN TERBARU
// ==========================================

$latestOrders = [];

$resultOrders = $conn->query("
    SELECT
        p.kode_pesanan,
        u.username,
        p.layanan,
        p.berat,
        p.total_harga,
        p.status,
        p.created_at
    FROM pesanan p
    LEFT JOIN users u ON u.id = p.user_id
    ORDER BY p.created_at DESC
    LIMIT 8
");

if ($resultOrders) {
    while ($row = $resultOrders->fetch_assoc()) {
        $latestOrders[] = $row;
    }
}

// ==========================================
// FORMAT STATUS
// ==========================================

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

    if ($status === 'menunggu_konfirmasi' || $status === 'menunggu_pembayaran') {
        return 'status-warning';
    }

    if ($status === 'siap_diambil') {
        return 'status-ready';
    }

    return 'status-process';
}

?>

<!DOCTYPE html>
<html lang="id">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Dashboard Admin - LaundryIndo</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">

    <link rel="stylesheet" href="home.css?v=<?= filemtime(__DIR__ . '/home.css') ?>">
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

            <a href="home.php" class="menu-item active">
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

            <!-- PEMBAYARAN -->

            <a href="pembayaran.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <rect x="2" y="5" width="20" height="14" rx="2" />
                    <path d="M2 10h20" />
                    <path d="M6 15h4" />
                </svg>
                <span>Pembayaran</span>
            </a>

            <!-- CASH -->

            <a href="cash.php" class="menu-item">
                <svg viewBox="0 0 24 24">
                    <rect x="2" y="6" width="20" height="12" rx="2" />
                    <circle cx="12" cy="12" r="3" />
                    <path d="M6 10h.01M18 14h.01" />
                    <path d="M5 3h14M5 21h14" />
                </svg>
                <span>Cash</span>
            </a>

            <!-- VOUCHER DISKON -->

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
                <h1>Home</h1>
                <p>Selamat datang kembali, <?= e($username) ?>! 👋</p>
            </div>

            <div class="date-label">
                <?= date('d M Y') ?>
            </div>

        </div>


        <!-- HERO -->

        <section class="hero">

            <div class="hero-content">

                <span class="hero-tag">
                    ✨ ADMINISTRATOR PANEL
                </span>

                <h2>Kelola Laundry<br>Lebih Mudah!</h2>

                <p>
                    Pantau pesanan pelanggan, kelola layanan,
                    dan lihat perkembangan bisnis LaundryIndo
                    melalui dashboard admin.
                </p>

            </div>

            <div class="hero-icon">
                <svg viewBox="0 0 24 24">
                    <path d="M20 8.5 12 4 4 8.5V20h16V8.5Z" />
                    <path d="M9 20v-6h6v6" />
                    <path d="m8 8 4 2 4-2" />
                </svg>
            </div>

        </section>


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

                <h3><?= number_format($stats['total'], 0, ',', '.') ?></h3>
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

                <h3><?= number_format($stats['menunggu'], 0, ',', '.') ?></h3>
                <p>Pesanan yang perlu dikonfirmasi</p>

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

                <h3><?= number_format($stats['diproses'], 0, ',', '.') ?></h3>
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

                <h3><?= number_format($stats['selesai'], 0, ',', '.') ?></h3>
                <p>Pesanan yang sudah diselesaikan</p>

            </div>

        </section>


        <!-- PESANAN TERBARU -->

        <div class="section-heading order-heading">

            <h2>Pesanan Terbaru</h2>

            <a href="pesanan.php">
                Lihat semua pesanan
            </a>

        </div>

        <section class="table-card">

            <?php if (count($latestOrders) > 0): ?>

                <div class="table-wrapper">

                    <table>

                        <thead>
                            <tr>
                                <th>Kode Pesanan</th>
                                <th>Pelanggan</th>
                                <th>Layanan</th>
                                <th>Berat</th>
                                <th>Total Harga</th>
                                <th>Status</th>
                                <th>Tanggal</th>
                            </tr>
                        </thead>

                        <tbody>

                            <?php foreach ($latestOrders as $order): ?>

                                <tr>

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
                                        <?= date('d/m/Y', strtotime($order['created_at'])) ?>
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

                    <h3>Belum Ada Pesanan</h3>

                    <p>
                        Pesanan pelanggan akan muncul di sini
                        setelah mereka membuat pemesanan.
                    </p>

                </div>

            <?php endif; ?>

        </section>


        <footer class="footer">
            © <?= date('Y') ?> LaundryIndo.
        </footer>

    </main>


    <!-- JAVASCRIPT HAMBURGER -->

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
