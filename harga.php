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
// DAFTAR LAYANAN
// ==========================================

$daftarLayanan = [
    'Cuci Reguler' => [
        'deskripsi' => 'Layanan pencucian pakaian reguler.',
        'icon' => 'regular'
    ],
    'Cuci & Setrika' => [
        'deskripsi' => 'Pakaian dicuci dan disetrika hingga rapi.',
        'icon' => 'setrika'
    ],
    'Express' => [
        'deskripsi' => 'Layanan laundry dengan pengerjaan prioritas.',
        'icon' => 'express'
    ]
];

// ==========================================
// BUAT TABEL JIKA BELUM ADA
// ==========================================

$conn->query("
    CREATE TABLE IF NOT EXISTS harga_layanan (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        layanan VARCHAR(50) NOT NULL UNIQUE,
        harga_per_kg INT UNSIGNED NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB
");

// ==========================================
// MASUKKAN HARGA AWAL
// ==========================================

$stmtInsert = $conn->prepare("
    INSERT IGNORE INTO harga_layanan
    (layanan, harga_per_kg)
    VALUES (?, ?)
");

foreach ([
    'Cuci Reguler' => 6000,
    'Cuci & Setrika' => 8000,
    'Express' => 12000
] as $namaLayanan => $hargaAwal) {

    $stmtInsert->bind_param("si", $namaLayanan, $hargaAwal);
    $stmtInsert->execute();
}

$stmtInsert->close();

// ==========================================
// CSRF TOKEN
// ==========================================

if (empty($_SESSION['csrf_harga'])) {
    $_SESSION['csrf_harga'] = bin2hex(random_bytes(32));
}

$csrfToken = $_SESSION['csrf_harga'];

// ==========================================
// PESAN NOTIFIKASI
// ==========================================

$successMessage = '';
$errorMessage = '';

// ==========================================
// SIMPAN PERUBAHAN HARGA
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';

    if (
        !is_string($token) ||
        !hash_equals($csrfToken, $token)
    ) {
        $errorMessage = 'Permintaan tidak valid. Silakan muat ulang halaman.';
    } else {

        $layanan = $_POST['layanan'] ?? '';
        $harga = $_POST['harga_per_kg'] ?? '';

        if (
            !is_string($layanan) ||
            !array_key_exists($layanan, $daftarLayanan)
        ) {
            $errorMessage = 'Jenis layanan tidak ditemukan.';
        } elseif (
            !is_string($harga) ||
            !ctype_digit($harga)
        ) {
            $errorMessage = 'Harga harus berupa angka.';
        } else {

            $harga = (int) $harga;

            if ($harga < 1 || $harga > 100000000) {

                $errorMessage = 'Harga harus antara Rp1 sampai Rp100.000.000.';

            } else {

                $stmtUpdate = $conn->prepare("
                    UPDATE harga_layanan
                    SET harga_per_kg = ?
                    WHERE layanan = ?
                    LIMIT 1
                ");

                $stmtUpdate->bind_param("is", $harga, $layanan);

                if ($stmtUpdate->execute()) {

                    if ($stmtUpdate->affected_rows >= 0) {
                        $successMessage = 'Harga layanan berhasil diperbarui.';
                    }

                } else {

                    $errorMessage = 'Gagal memperbarui harga layanan.';

                }

                $stmtUpdate->close();
            }
        }
    }
}

// ==========================================
// AMBIL DATA HARGA
// ==========================================

$hargaLayanan = [];

$resultHarga = $conn->query("
    SELECT layanan, harga_per_kg, updated_at
    FROM harga_layanan
");

if ($resultHarga) {

    while ($row = $resultHarga->fetch_assoc()) {

        $hargaLayanan[$row['layanan']] = $row;

    }
}

// ==========================================
// FORMAT RUPIAH
// ==========================================

function rupiah(int $nominal): string
{
    return 'Rp' . number_format($nominal, 0, ',', '.');
}

?>

<!DOCTYPE html>
<html lang="id">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Harga Layanan - LaundryIndo</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">

    <link rel="stylesheet" href="home.css?v=<?= filemtime(__DIR__ . '/home.css') ?>">
    <link rel="stylesheet" href="harga.css?v=<?= filemtime(__DIR__ . '/harga.css') ?>">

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


            <a href="harga.php" class="menu-item active">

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

                <h1>Harga Layanan</h1>

                <p>Kelola harga setiap layanan laundry.</p>

            </div>

            <div class="date-label">
                <?= date('d M Y') ?>
            </div>

        </div>


        <!-- HERO -->

        <section class="hero price-hero">

            <div class="hero-content">

                <span class="hero-tag">
                    ✨ PENGATURAN HARGA
                </span>

                <h2>Atur Harga<br>Layanan Laundry!</h2>

                <p>
                    Tentukan harga setiap layanan laundry
                    sesuai kebutuhan bisnis. Perubahan harga
                    akan digunakan untuk pesanan baru.
                </p>

            </div>

            <div class="hero-icon">

                <svg viewBox="0 0 24 24">
                    <path d="M12 2v20" />
                    <path d="M17 5H9.5a3.5 3.5 0 0 0 0 7H14a3.5 3.5 0 0 1 0 7H6" />
                </svg>

            </div>

        </section>


        <!-- NOTIFIKASI -->

        <?php if ($successMessage !== ''): ?>

            <div class="alert alert-success">

                <svg viewBox="0 0 24 24">
                    <path d="m5 12 4 4L19 6" />
                </svg>

                <?= e($successMessage) ?>

            </div>

        <?php endif; ?>


        <?php if ($errorMessage !== ''): ?>

            <div class="alert alert-error">

                <svg viewBox="0 0 24 24">
                    <circle cx="12" cy="12" r="9" />
                    <path d="M12 8v5M12 16h.01" />
                </svg>

                <?= e($errorMessage) ?>

            </div>

        <?php endif; ?>


        <!-- SECTION HEADING -->

        <div class="section-heading price-section-heading">

            <h2>Daftar Harga Layanan</h2>

            <span class="price-unit">Harga per kilogram</span>

        </div>


        <!-- PRICE CARDS -->

        <section class="price-grid">

            <?php foreach ($daftarLayanan as $namaLayanan => $layananData): ?>

                <?php

                $dataHarga = $hargaLayanan[$namaLayanan] ?? null;

                $hargaSekarang = (int) ($dataHarga['harga_per_kg'] ?? 0);

                ?>

                <div class="price-card">

                    <div class="price-card-top">

                        <div class="price-icon <?= e($layananData['icon']) ?>">

                            <?php if ($layananData['icon'] === 'regular'): ?>

                                <svg viewBox="0 0 24 24">
                                    <path d="M4 7h16l-1 13H5L4 7Z" />
                                    <path d="M8 7a4 4 0 0 1 8 0" />
                                    <path d="M9 12h6" />
                                </svg>

                            <?php elseif ($layananData['icon'] === 'setrika'): ?>

                                <svg viewBox="0 0 24 24">
                                    <path d="M3 16h18l-2-7H9a6 6 0 0 0-6 6v1Z" />
                                    <path d="M9 9V6h6" />
                                    <path d="M7 20h10" />
                                </svg>

                            <?php else: ?>

                                <svg viewBox="0 0 24 24">
                                    <circle cx="12" cy="12" r="9" />
                                    <path d="M12 7v5l3 2" />
                                    <path d="M5 5l2 2M19 5l-2 2" />
                                </svg>

                            <?php endif; ?>

                        </div>

                        <span class="price-status">
                            Aktif
                        </span>

                    </div>


                    <div class="price-info">

                        <h3><?= e($namaLayanan) ?></h3>

                        <p><?= e($layananData['deskripsi']) ?></p>

                    </div>


                    <div class="current-price">

                        <span>Harga saat ini</span>

                        <h2>
                            <?= rupiah($hargaSekarang) ?>
                            <small>/kg</small>
                        </h2>

                    </div>


                    <form method="POST" action="harga.php" class="price-form">

                        <input
                            type="hidden"
                            name="csrf_token"
                            value="<?= e($csrfToken) ?>"
                        >

                        <input
                            type="hidden"
                            name="layanan"
                            value="<?= e($namaLayanan) ?>"
                        >

                        <label for="harga-<?= e($layananData['icon']) ?>">
                            Ubah harga per kg
                        </label>

                        <div class="price-input-wrapper">

                            <span>Rp</span>

                            <input
                                type="number"
                                id="harga-<?= e($layananData['icon']) ?>"
                                name="harga_per_kg"
                                value="<?= $hargaSekarang ?>"
                                min="1"
                                max="100000000"
                                step="1"
                                required
                            >

                        </div>

                        <button type="submit" class="save-price-button">

                            <svg viewBox="0 0 24 24">
                                <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2Z" />
                                <path d="M17 21v-8H7v8M7 3v5h8" />
                            </svg>

                            Simpan Harga

                        </button>

                    </form>

                    <?php if (!empty($dataHarga['updated_at'])): ?>

                        <div class="price-updated">

                            Terakhir diperbarui:
                            <?= date('d/m/Y H:i', strtotime($dataHarga['updated_at'])) ?>

                        </div>

                    <?php endif; ?>

                </div>

            <?php endforeach; ?>

        </section>


        <!-- INFORMASI -->

        <section class="price-information">

            <div class="information-icon">

                <svg viewBox="0 0 24 24">
                    <circle cx="12" cy="12" r="9" />
                    <path d="M12 11v5M12 8h.01" />
                </svg>

            </div>

            <div>

                <h3>Informasi Perubahan Harga</h3>

                <p>
                    Harga yang diperbarui akan digunakan untuk
                    perhitungan pesanan baru. Pesanan yang sudah
                    dibuat tetap menggunakan harga per kilogram
                    yang tersimpan saat pelanggan melakukan pemesanan.
                </p>

            </div>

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
