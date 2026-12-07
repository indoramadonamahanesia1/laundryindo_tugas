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

function e($value): string
{
    return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES, 'UTF-8');
}

function rupiah($value): string
{
    return 'Rp' . number_format((float) $value, 0, ',', '.');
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

if (empty($_SESSION['csrf_voucher'])) {
    $_SESSION['csrf_voucher'] = bin2hex(random_bytes(32));
}

$csrfToken = $_SESSION['csrf_voucher'];

// ==========================================
// FLASH MESSAGE
// ==========================================

$successMessage = $_SESSION['voucher_success'] ?? '';
$errorMessage = $_SESSION['voucher_error'] ?? '';

unset($_SESSION['voucher_success'], $_SESSION['voucher_error']);

// ==========================================
// DAFTAR JENIS DISKON
// ==========================================

$jenisDiskon = [
    'persen' => 'Persentase (%)',
    'nominal' => 'Potongan Harga (Rp)'
];

// ==========================================
// PROSES FORM
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';

    if (!is_string($token) || !hash_equals($csrfToken, $token)) {

        $_SESSION['voucher_error'] = 'Permintaan tidak valid. Silakan coba lagi.';

    } else {

        $action = $_POST['action'] ?? '';

        // ==================================
        // TAMBAH VOUCHER
        // ==================================

        if ($action === 'tambah') {

            $kode = strtoupper(trim((string) ($_POST['kode_voucher'] ?? '')));
            $kode = preg_replace('/[^A-Z0-9_-]/', '', $kode);

            $jenis = (string) ($_POST['jenis_diskon'] ?? '');
            $nilai = (float) ($_POST['nilai_diskon'] ?? 0);

            $minimal = (int) ($_POST['minimal_transaksi'] ?? 0);

            $maksimalInput = trim((string) ($_POST['maksimal_diskon'] ?? ''));
            $maksimal = $maksimalInput === '' ? null : (int) $maksimalInput;

            $batasInput = trim((string) ($_POST['batas_penggunaan'] ?? ''));
            $batas = $batasInput === '' ? null : (int) $batasInput;

            $tanggalMulaiInput = (string) ($_POST['tanggal_mulai'] ?? '');
            $tanggalBerakhirInput = (string) ($_POST['tanggal_berakhir'] ?? '');

            $tanggalMulai = DateTime::createFromFormat('Y-m-d\TH:i', $tanggalMulaiInput);
            $tanggalBerakhir = DateTime::createFromFormat('Y-m-d\TH:i', $tanggalBerakhirInput);

            $validMulai = $tanggalMulai && $tanggalMulai->format('Y-m-d\TH:i') === $tanggalMulaiInput;
            $validBerakhir = $tanggalBerakhir && $tanggalBerakhir->format('Y-m-d\TH:i') === $tanggalBerakhirInput;

            if (strlen($kode) < 3 || strlen($kode) > 30) {

                $_SESSION['voucher_error'] = 'Kode voucher harus terdiri dari 3 sampai 30 karakter.';

            } elseif (!isset($jenisDiskon[$jenis])) {

                $_SESSION['voucher_error'] = 'Jenis diskon tidak valid.';

            } elseif ($nilai <= 0) {

                $_SESSION['voucher_error'] = 'Nilai diskon harus lebih dari 0.';

            } elseif ($jenis === 'persen' && $nilai > 100) {

                $_SESSION['voucher_error'] = 'Diskon persentase maksimal 100%.';

            } elseif ($minimal < 0) {

                $_SESSION['voucher_error'] = 'Minimal transaksi tidak valid.';

            } elseif ($maksimal !== null && ($maksimal <= 0 || $jenis !== 'persen')) {

                $_SESSION['voucher_error'] = 'Maksimal diskon hanya dapat diisi untuk diskon persentase.';

            } elseif ($batas !== null && $batas < 1) {

                $_SESSION['voucher_error'] = 'Batas penggunaan minimal 1 kali.';

            } elseif (!$validMulai || !$validBerakhir) {

                $_SESSION['voucher_error'] = 'Tanggal voucher tidak valid.';

            } elseif ($tanggalBerakhir <= $tanggalMulai) {

                $_SESSION['voucher_error'] = 'Tanggal berakhir harus setelah tanggal mulai.';

            } else {

                try {

                    $tanggalMulaiDB = $tanggalMulai->format('Y-m-d H:i:s');
                    $tanggalBerakhirDB = $tanggalBerakhir->format('Y-m-d H:i:s');

                    $stmt = $conn->prepare("
                        INSERT INTO voucher (
                            kode_voucher,
                            jenis_diskon,
                            nilai_diskon,
                            minimal_transaksi,
                            maksimal_diskon,
                            batas_penggunaan,
                            tanggal_mulai,
                            tanggal_berakhir,
                            aktif
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
                    ");

                    $stmt->bind_param(
                        "ssdiiiss",
                        $kode,
                        $jenis,
                        $nilai,
                        $minimal,
                        $maksimal,
                        $batas,
                        $tanggalMulaiDB,
                        $tanggalBerakhirDB
                    );

                    $stmt->execute();
                    $stmt->close();

                    $_SESSION['voucher_success'] = 'Voucher berhasil dibuat.';

                } catch (Throwable $e) {

                    $errorCode = (
                        isset($stmt) && $stmt instanceof mysqli_stmt
                    ) ? $stmt->errno : $conn->errno;

                    if (isset($stmt) && $stmt instanceof mysqli_stmt) {
                        $stmt->close();
                    }

                    if ($errorCode === 1062) {
                        $_SESSION['voucher_error'] = 'Kode voucher sudah digunakan.';
                    } else {
                        $_SESSION['voucher_error'] = 'Voucher gagal dibuat. Periksa kembali data yang dimasukkan.';
                    }
                }
            }
        }

        // ==================================
        // AKTIFKAN / NONAKTIFKAN VOUCHER
        // ==================================

        elseif ($action === 'toggle') {

            $voucherId = (int) ($_POST['voucher_id'] ?? 0);

            if ($voucherId < 1) {

                $_SESSION['voucher_error'] = 'Voucher tidak ditemukan.';

            } else {

                $stmt = $conn->prepare("
                    UPDATE voucher
                    SET aktif = IF(aktif = 1, 0, 1)
                    WHERE id = ?
                    LIMIT 1
                ");

                $stmt->bind_param("i", $voucherId);
                $stmt->execute();

                if ($stmt->affected_rows > 0) {
                    $_SESSION['voucher_success'] = 'Status voucher berhasil diperbarui.';
                } else {
                    $_SESSION['voucher_error'] = 'Voucher tidak ditemukan atau statusnya tidak berubah.';
                }

                $stmt->close();
            }
        }

        // ==================================
        // HAPUS VOUCHER
        // ==================================

        elseif ($action === 'hapus') {

            $voucherId = (int) ($_POST['voucher_id'] ?? 0);

            if ($voucherId < 1) {

                $_SESSION['voucher_error'] = 'Voucher tidak ditemukan.';

            } else {

                $stmt = $conn->prepare("
                    DELETE FROM voucher
                    WHERE id = ?
                    LIMIT 1
                ");

                $stmt->bind_param("i", $voucherId);
                $stmt->execute();

                if ($stmt->affected_rows > 0) {
                    $_SESSION['voucher_success'] = 'Voucher berhasil dihapus dari database.';
                } else {
                    $_SESSION['voucher_error'] = 'Voucher tidak ditemukan atau sudah dihapus.';
                }

                $stmt->close();
            }
        }

        else {

            $_SESSION['voucher_error'] = 'Aksi tidak dikenal.';
        }
    }

    header("Location: voucher.php");
    exit;
}

// ==========================================
// STATISTIK VOUCHER
// ==========================================

$stats = [
    'total' => 0,
    'aktif' => 0,
    'belum' => 0,
    'kedaluwarsa' => 0
];

$resultStats = $conn->query("
    SELECT
        COUNT(*) AS total,
        SUM(
            aktif = 1
            AND NOW() BETWEEN tanggal_mulai AND tanggal_berakhir
            AND (batas_penggunaan IS NULL OR jumlah_digunakan < batas_penggunaan)
        ) AS aktif,
        SUM(
            aktif = 1
            AND NOW() < tanggal_mulai
        ) AS belum,
        SUM(
            NOW() > tanggal_berakhir
        ) AS kedaluwarsa
    FROM voucher
");

if ($resultStats) {
    $dataStats = $resultStats->fetch_assoc();

    foreach ($stats as $key => $value) {
        $stats[$key] = (int) ($dataStats[$key] ?? 0);
    }
}

// ==========================================
// AMBIL SEMUA VOUCHER
// ==========================================

$vouchers = [];

$resultVouchers = $conn->query("
    SELECT *
    FROM voucher
    ORDER BY created_at DESC
");

if ($resultVouchers) {
    while ($row = $resultVouchers->fetch_assoc()) {
        $vouchers[] = $row;
    }
}

// ==========================================
// STATUS VOUCHER
// ==========================================

function voucherStatus(array $voucher): array
{
    if ((int) $voucher['aktif'] !== 1) {
        return ['Nonaktif', 'voucher-inactive'];
    }

    $now = time();
    $start = strtotime($voucher['tanggal_mulai']);
    $end = strtotime($voucher['tanggal_berakhir']);

    if ($now < $start) {
        return ['Belum Aktif', 'voucher-pending'];
    }

    if ($now > $end) {
        return ['Kedaluwarsa', 'voucher-expired'];
    }

    if (
        $voucher['batas_penggunaan'] !== null &&
        (int) $voucher['jumlah_digunakan'] >= (int) $voucher['batas_penggunaan']
    ) {
        return ['Kuota Habis', 'voucher-expired'];
    }

    return ['Aktif', 'voucher-active'];
}

?>

<!DOCTYPE html>
<html lang="id">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Voucher Diskon - LaundryIndo</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">

    <link rel="stylesheet" href="home.css?v=<?= filemtime(__DIR__ . '/home.css') ?>">
    <link rel="stylesheet" href="voucher.css?v=<?= filemtime(__DIR__ . '/voucher.css') ?>">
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

            <a href="voucher.php" class="menu-item active">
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
                <h1>Voucher Diskon</h1>
                <p>Buat dan kelola voucher diskon untuk pelanggan.</p>
            </div>

            <div class="date-label">
                <?= date('d M Y') ?>
            </div>

        </div>

        <!-- NOTIFIKASI -->

        <?php if ($successMessage !== ''): ?>

            <div class="alert alert-success">
                <span>✓</span>
                <?= e($successMessage) ?>
            </div>

        <?php endif; ?>

        <?php if ($errorMessage !== ''): ?>

            <div class="alert alert-error">
                <span>!</span>
                <?= e($errorMessage) ?>
            </div>

        <?php endif; ?>

        <!-- STATISTIK -->

        <div class="section-heading">
            <h2>Ringkasan Voucher</h2>
        </div>

        <section class="stats-grid voucher-stats">

            <div class="stat-card">
                <div class="stat-top">
                    <div class="stat-icon icon-blue">
                        <svg viewBox="0 0 24 24">
                            <path d="M20.5 13.5 13 21l-10-10V3h8l9.5 9.5a1.4 1.4 0 0 1 0 2Z" />
                            <circle cx="7.5" cy="7.5" r="1" />
                        </svg>
                    </div>
                    <span class="stat-label">Semua Voucher</span>
                </div>
                <h3><?= number_format($stats['total'], 0, ',', '.') ?></h3>
                <p>Total voucher yang telah dibuat</p>
            </div>

            <div class="stat-card">
                <div class="stat-top">
                    <div class="stat-icon icon-green">
                        <svg viewBox="0 0 24 24">
                            <path d="m5 12 4 4L19 6" />
                        </svg>
                    </div>
                    <span class="stat-label">Voucher Aktif</span>
                </div>
                <h3><?= number_format($stats['aktif'], 0, ',', '.') ?></h3>
                <p>Voucher yang dapat digunakan saat ini</p>
            </div>

            <div class="stat-card">
                <div class="stat-top">
                    <div class="stat-icon icon-orange">
                        <svg viewBox="0 0 24 24">
                            <circle cx="12" cy="12" r="9" />
                            <path d="M12 7v5l3 2" />
                        </svg>
                    </div>
                    <span class="stat-label">Belum Aktif</span>
                </div>
                <h3><?= number_format($stats['belum'], 0, ',', '.') ?></h3>
                <p>Voucher yang belum memasuki masa berlaku</p>
            </div>

            <div class="stat-card">
                <div class="stat-top">
                    <div class="stat-icon icon-purple">
                        <svg viewBox="0 0 24 24">
                            <circle cx="12" cy="12" r="9" />
                            <path d="m9 9 6 6m0-6-6 6" />
                        </svg>
                    </div>
                    <span class="stat-label">Kedaluwarsa</span>
                </div>
                <h3><?= number_format($stats['kedaluwarsa'], 0, ',', '.') ?></h3>
                <p>Voucher yang telah melewati tanggal berakhir</p>
            </div>

        </section>

        <!-- FORM TAMBAH VOUCHER -->

        <div class="section-heading">
            <h2>Buat Voucher Baru</h2>
        </div>

        <section class="voucher-form-card">

            <div class="form-card-heading">
                <div class="form-heading-icon">
                    <svg viewBox="0 0 24 24">
                        <path d="M12 5v14M5 12h14" />
                    </svg>
                </div>

                <div>
                    <h3>Informasi Voucher</h3>
                    <p>Isi informasi voucher yang ingin kamu buat.</p>
                </div>
            </div>

            <form method="POST" action="voucher.php" class="voucher-form">

                <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                <input type="hidden" name="action" value="tambah">

                <div class="form-grid">

                    <div class="form-group">
                        <label for="kode_voucher">Kode Voucher</label>
                        <input type="text" id="kode_voucher" name="kode_voucher" placeholder="Contoh: HEMAT20" maxlength="30" required autocomplete="off">
                        <small>Kode akan otomatis diubah menjadi huruf kapital.</small>
                    </div>

                    <div class="form-group">
                        <label for="jenis_diskon">Jenis Diskon</label>
                        <select id="jenis_diskon" name="jenis_diskon" required>
                            <option value="persen">Persentase (%)</option>
                            <option value="nominal">Potongan Harga (Rp)</option>
                        </select>
                    </div>

                    <div class="form-group">
                        <label for="nilai_diskon">Nilai Diskon</label>
                        <input type="number" id="nilai_diskon" name="nilai_diskon" placeholder="Contoh: 20" min="1" step="0.01" required>
                        <small id="diskonHint">Masukkan persentase diskon, maksimal 100%.</small>
                    </div>

                    <div class="form-group">
                        <label for="minimal_transaksi">Minimal Transaksi (Rp)</label>
                        <input type="number" id="minimal_transaksi" name="minimal_transaksi" placeholder="Contoh: 30000" min="0" value="0" required>
                    </div>

                    <div class="form-group" id="maksimalGroup">
                        <label for="maksimal_diskon">Maksimal Potongan (Rp)</label>
                        <input type="number" id="maksimal_diskon" name="maksimal_diskon" placeholder="Contoh: 15000" min="1">
                        <small>Opsional, hanya untuk diskon persentase.</small>
                    </div>

                    <div class="form-group">
                        <label for="batas_penggunaan">Batas Penggunaan</label>
                        <input type="number" id="batas_penggunaan" name="batas_penggunaan" placeholder="Kosongkan jika tidak dibatasi" min="1">
                        <small>Contoh: 100 berarti maksimal 100 kali digunakan.</small>
                    </div>

                    <div class="form-group">
                        <label for="tanggal_mulai">Tanggal Mulai</label>
                        <input type="datetime-local" id="tanggal_mulai" name="tanggal_mulai" value="<?= date('Y-m-d\TH:i') ?>" required>
                    </div>

                    <div class="form-group">
                        <label for="tanggal_berakhir">Tanggal Berakhir</label>
                        <input type="datetime-local" id="tanggal_berakhir" name="tanggal_berakhir" required>
                    </div>

                </div>

                <div class="form-bottom">
                    <p>
                        <span>ⓘ</span>
                        Voucher dapat digunakan pelanggan sesuai masa berlaku dan batas penggunaan.
                    </p>

                    <button type="submit" class="btn-create">
                        <svg viewBox="0 0 24 24">
                            <path d="M12 5v14M5 12h14" />
                        </svg>
                        Buat Voucher
                    </button>
                </div>

            </form>

        </section>

        <!-- DAFTAR VOUCHER -->

        <div class="section-heading voucher-list-heading">
            <div>
                <h2>Daftar Voucher</h2>
                <p>Kelola voucher yang sudah dibuat.</p>
            </div>

            <span class="total-voucher">
                <?= count($vouchers) ?> Voucher
            </span>
        </div>

        <section class="voucher-list">

            <?php if (count($vouchers) > 0): ?>

                <?php foreach ($vouchers as $voucher): ?>

                    <?php
                    [$statusText, $statusClass] = voucherStatus($voucher);

                    if ($voucher['jenis_diskon'] === 'persen') {
                        $diskonText = rtrim(rtrim(number_format((float) $voucher['nilai_diskon'], 2, ',', '.'), '0'), ',') . '%';
                    } else {
                        $diskonText = rupiah($voucher['nilai_diskon']);
                    }

                    $batasText = $voucher['batas_penggunaan'] === null
                        ? 'Tidak dibatasi'
                        : number_format((int) $voucher['batas_penggunaan'], 0, ',', '.') . ' kali';
                    ?>

                    <article class="voucher-card">

                        <div class="voucher-card-main">

                            <div class="voucher-ticket-icon">
                                <svg viewBox="0 0 24 24">
                                    <path d="M20.5 13.5 13 21l-10-10V3h8l9.5 9.5a1.4 1.4 0 0 1 0 2Z" />
                                    <circle cx="7.5" cy="7.5" r="1" />
                                    <path d="m10 14 4-4" />
                                    <path d="M10 10h.01M14 14h.01" />
                                </svg>
                            </div>

                            <div class="voucher-info">

                                <div class="voucher-code-row">
                                    <h3><?= e($voucher['kode_voucher']) ?></h3>

                                    <span class="voucher-status <?= e($statusClass) ?>">
                                        <?= e($statusText) ?>
                                    </span>
                                </div>

                                <div class="voucher-discount">
                                    <?= e($diskonText) ?> OFF
                                </div>

                                <div class="voucher-description">

                                    Minimal transaksi:
                                    <strong><?= rupiah($voucher['minimal_transaksi']) ?></strong>

                                    <?php if ($voucher['maksimal_diskon'] !== null): ?>
                                        <span class="description-dot">•</span>
                                        Maksimal potongan:
                                        <strong><?= rupiah($voucher['maksimal_diskon']) ?></strong>
                                    <?php endif; ?>

                                </div>

                                <div class="voucher-meta">

                                    <span>
                                        <svg viewBox="0 0 24 24">
                                            <circle cx="12" cy="12" r="9" />
                                            <path d="M12 7v5l3 2" />
                                        </svg>
                                        <?= date('d/m/Y H:i', strtotime($voucher['tanggal_mulai'])) ?>
                                        –
                                        <?= date('d/m/Y H:i', strtotime($voucher['tanggal_berakhir'])) ?>
                                    </span>

                                    <span>
                                        <svg viewBox="0 0 24 24">
                                            <path d="M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
                                            <circle cx="10" cy="7" r="4" />
                                            <path d="M20 8v6M17 11h6" />
                                        </svg>
                                        Digunakan:
                                        <?= number_format((int) $voucher['jumlah_digunakan'], 0, ',', '.') ?>
                                        /
                                        <?= $voucher['batas_penggunaan'] === null ? '∞' : number_format((int) $voucher['batas_penggunaan'], 0, ',', '.') ?>
                                    </span>

                                </div>

                            </div>

                        </div>

                        <div class="voucher-card-action">

                            <div class="voucher-action-buttons">

                                <!-- AKTIFKAN / NONAKTIFKAN -->

                                <form method="POST" action="voucher.php"
                                    onsubmit="return confirm('Yakin ingin mengubah status voucher ini?');">

                                    <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                                    <input type="hidden" name="action" value="toggle">
                                    <input type="hidden" name="voucher_id" value="<?= (int) $voucher['id'] ?>">

                                    <?php if ((int) $voucher['aktif'] === 1): ?>

                                        <button type="submit" class="btn-toggle btn-disable">
                                            Nonaktifkan
                                        </button>

                                    <?php else: ?>

                                        <button type="submit" class="btn-toggle btn-enable">
                                            Aktifkan
                                        </button>

                                    <?php endif; ?>

                                </form>

                                <!-- HAPUS VOUCHER -->

                                <form method="POST" action="voucher.php"
                                    onsubmit="return confirm('Yakin ingin menghapus voucher <?= e($voucher['kode_voucher']) ?> secara permanen? Data voucher akan dihapus dari database dan tidak dapat dikembalikan.');">

                                    <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                                    <input type="hidden" name="action" value="hapus">
                                    <input type="hidden" name="voucher_id" value="<?= (int) $voucher['id'] ?>">

                                    <button type="submit" class="btn-toggle btn-delete">
                                        <svg viewBox="0 0 24 24">
                                            <path d="M3 6h18" />
                                            <path d="M8 6V4h8v2" />
                                            <path d="m19 6-1 14H6L5 6" />
                                            <path d="M10 11v5M14 11v5" />
                                        </svg>
                                        Hapus
                                    </button>

                                </form>

                            </div>

                        </div>

                    </article>

                <?php endforeach; ?>

            <?php else: ?>

                <div class="empty-orders">

                    <div class="empty-icon">
                        <svg viewBox="0 0 24 24">
                            <path d="M20.5 13.5 13 21l-10-10V3h8l9.5 9.5a1.4 1.4 0 0 1 0 2Z" />
                            <circle cx="7.5" cy="7.5" r="1" />
                        </svg>
                    </div>

                    <h3>Belum Ada Voucher</h3>

                    <p>
                        Voucher yang kamu buat akan muncul di sini.
                        Mulai buat voucher diskon pertamamu.
                    </p>

                </div>

            <?php endif; ?>

        </section>

        <footer class="footer">
            © <?= date('Y') ?> LaundryIndo.
        </footer>

    </main>

    <!-- JAVASCRIPT -->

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

        // ==================================
        // JENIS DISKON
        // ==================================

        const jenisDiskon = document.getElementById('jenis_diskon');
        const maksimalGroup = document.getElementById('maksimalGroup');
        const maksimalInput = document.getElementById('maksimal_diskon');
        const diskonHint = document.getElementById('diskonHint');
        const nilaiDiskon = document.getElementById('nilai_diskon');

        function updateJenisDiskon() {

            if (jenisDiskon.value === 'persen') {

                maksimalGroup.style.display = 'flex';
                diskonHint.textContent = 'Masukkan persentase diskon, maksimal 100%.';

                nilaiDiskon.max = '100';
                nilaiDiskon.step = '0.01';

                maksimalInput.disabled = false;

            } else {

                maksimalGroup.style.display = 'none';
                diskonHint.textContent = 'Masukkan nominal potongan dalam Rupiah.';

                nilaiDiskon.removeAttribute('max');
                nilaiDiskon.step = '1';

                maksimalInput.value = '';
                maksimalInput.disabled = true;
            }
        }

        jenisDiskon.addEventListener('change', updateJenisDiskon);

        updateJenisDiskon();

        // ==================================
        // FORMAT KODE VOUCHER
        // ==================================

        document.getElementById('kode_voucher').addEventListener('input', function() {
            this.value = this.value.toUpperCase().replace(/[^A-Z0-9_-]/g, '');
        });

        // ==================================
        // VALIDASI TANGGAL
        // ==================================

        const tanggalMulai = document.getElementById('tanggal_mulai');
        const tanggalBerakhir = document.getElementById('tanggal_berakhir');

        tanggalMulai.addEventListener('change', function() {
            tanggalBerakhir.min = this.value;

            if (tanggalBerakhir.value && tanggalBerakhir.value <= this.value) {
                tanggalBerakhir.value = '';
            }
        });

        tanggalBerakhir.addEventListener('change', function() {
            if (tanggalMulai.value && this.value <= tanggalMulai.value) {
                alert('Tanggal berakhir harus setelah tanggal mulai.');
                this.value = '';
            }
        });
    </script>

</body>

</html>