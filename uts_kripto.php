<?php

session_start();

// 1. Caesar Cipher
function caesarCipher($text, $shift, $mode) {
    $result = '';
    $shift = $mode == 'decrypt' ? (26 - $shift) % 26 : $shift;
    $shift = $shift % 26;
    
    for ($i = 0; $i < strlen($text); $i++) {
        $char = $text[$i];
        if (ctype_upper($char)) {
            $result .= chr((ord($char) - 65 + $shift) % 26 + 65);
        } elseif (ctype_lower($char)) {
            $result .= chr((ord($char) - 97 + $shift) % 26 + 97);
        } else {
            $result .= $char;
        }
    }
    return $result;
}

// 2. XOR Cipher dengan bin2hex output
function xorCipher($text, $key) {
    $result = '';
    $keyLen = strlen($key);
    for ($i = 0; $i < strlen($text); $i++) {
        $result .= $text[$i] ^ $key[$i % $keyLen];
    }
    return bin2hex($result);
}

function xorDecrypt($hexText, $key) {
    $text = hex2bin($hexText);
    $result = '';
    $keyLen = strlen($key);
    for ($i = 0; $i < strlen($text); $i++) {
        $result .= $text[$i] ^ $key[$i % $keyLen];
    }
    return $result;
}

// 3. RSA Functions
function generateRSAKeys() {
    if (!extension_loaded('openssl')) {
        return generateSimpleKeys();
    }
    
    $config = [
        "digest_alg" => "sha256",
        "private_key_bits" => 2048,
        "private_key_type" => OPENSSL_KEYTYPE_RSA,
    ];
    
    $configPaths = [
        'C:/xampp/php/extras/openssl/openssl.cnf',
        'C:/xampp/apache/bin/openssl.cnf',
        'C:/xampp/php/openssl.cnf',
        getenv('OPENSSL_CONF')
    ];
    
    foreach ($configPaths as $path) {
        if ($path && file_exists($path)) {
            $config['config'] = $path;
            break;
        }
    }
    
    $resource = @openssl_pkey_new($config);
    
    if ($resource === false) {
        while (@openssl_error_string()) {}
        return generateSimpleKeys();
    }
    
    $privateKey = '';
    if (!@openssl_pkey_export($resource, $privateKey, null, $config)) {
        while (@openssl_error_string()) {}
        return generateSimpleKeys();
    }
    
    if (empty($privateKey)) {
        return generateSimpleKeys();
    }
    
    $keyDetails = @openssl_pkey_get_details($resource);
    if ($keyDetails === false || !isset($keyDetails['key'])) {
        return generateSimpleKeys();
    }
    
    $publicKey = $keyDetails['key'];
    
    $_SESSION['rsa_private'] = $privateKey;
    $_SESSION['rsa_public'] = $publicKey;
    $_SESSION['rsa_mode'] = 'openssl';
    
    return ['public' => $publicKey, 'private' => $privateKey, 'success' => true, 'mode' => 'OpenSSL (RSA 2048)'];
}

function generateSimpleKeys() {
    $randomId = bin2hex(random_bytes(32));
    
    $privateKey = "-----BEGIN PRIVATE KEY-----\n" . 
                  "DEMO MODE - Key for demonstration only\n" .
                  chunk_split($randomId, 64, "\n") . 
                  "-----END PRIVATE KEY-----\n";
    
    $publicKey = "-----BEGIN PUBLIC KEY-----\n" . 
                 "DEMO MODE - Key for demonstration only\n" .
                 chunk_split(base64_encode($randomId), 64, "\n") . 
                 "-----END PUBLIC KEY-----\n";
    
    $_SESSION['rsa_private'] = $privateKey;
    $_SESSION['rsa_public'] = $publicKey;
    $_SESSION['rsa_mode'] = 'simple';
    
    return ['public' => $publicKey, 'private' => $privateKey, 'success' => true, 'mode' => 'Simple (Demo)'];
}

function rsaEncrypt($text, $publicKey) {
    if (isset($_SESSION['rsa_mode']) && $_SESSION['rsa_mode'] === 'openssl') {
        $encrypted = '';
        if (@openssl_public_encrypt($text, $encrypted, $publicKey)) {
            return base64_encode($encrypted);
        }
    }
    
    $key = hash('sha256', $publicKey, true);
    $iv = random_bytes(16);
    $encrypted = openssl_encrypt($text, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
    return "[AES] " . base64_encode($iv . $encrypted);
}

function rsaDecrypt($encryptedBase64, $privateKey) {
    if (strpos($encryptedBase64, '[AES] ') === 0) {
        $data = base64_decode(substr($encryptedBase64, 6));
        $key = hash('sha256', $privateKey, true);
        $iv = substr($data, 0, 16);
        $ciphertext = substr($data, 16);
        $decrypted = openssl_decrypt($ciphertext, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
        return $decrypted !== false ? $decrypted : "[Decryption Failed]";
    }
    
    if (isset($_SESSION['rsa_mode']) && $_SESSION['rsa_mode'] === 'openssl') {
        $encrypted = base64_decode($encryptedBase64);
        $decrypted = '';
        if (@openssl_private_decrypt($encrypted, $decrypted, $privateKey)) {
            return $decrypted;
        }
    }
    
    return "[Decryption Failed]";
}

// 4. Digital Signature Functions
function signDocument($text, $privateKey) {
    if (isset($_SESSION['rsa_mode']) && $_SESSION['rsa_mode'] === 'openssl') {
        $signature = '';
        if (@openssl_sign($text, $signature, $privateKey, OPENSSL_ALGO_SHA256)) {
            return base64_encode($signature);
        }
    }
    
    $key = hash('sha256', $privateKey, true);
    $signature = hash_hmac('sha256', $text, $key, true);
    return "HMAC:" . base64_encode($signature);
}

function verifySignature($text, $signatureBase64, $publicKey) {
    if (strpos($signatureBase64, 'HMAC:') === 0) {
        $sigBase64 = substr($signatureBase64, 5);
        $signature = base64_decode($sigBase64);
        $key = hash('sha256', $publicKey, true);
        $expected = hash_hmac('sha256', $text, $key, true);
        return hash_equals($signature, $expected);
    }
    
    if (isset($_SESSION['rsa_mode']) && $_SESSION['rsa_mode'] === 'openssl') {
        $signature = base64_decode($signatureBase64);
        $result = @openssl_verify($text, $signature, $publicKey, OPENSSL_ALGO_SHA256);
        return $result === 1;
    }
    
    return false;
}

$action = $_POST['action'] ?? 'home';
$result = '';
$error = '';
$infoMessage = '';
$showKeys = false;
$publicKeyDisplay = '';
$privateKeyDisplay = '';

// Handle generate RSA keys
if ($action == 'rsa_gen') {
    $keys = generateRSAKeys();
    if (isset($keys['error'])) {
        $error = $keys['error'];
    } else {
        $infoMessage = "✅ Mode: " . $keys['mode'];
        $publicKeyDisplay = $keys['public'];
        $privateKeyDisplay = $keys['private'];
        $showKeys = true;
        $result = "RSA Key Pair berhasil digenerate!";
    }
}

// Handle Caesar
elseif ($action == 'caesar') {
    $text = $_POST['caesar_text'] ?? '';
    $shift = intval($_POST['caesar_shift'] ?? 0);
    $mode = $_POST['caesar_mode'] ?? 'encrypt';
    if ($text !== '') {
        $result = caesarCipher($text, $shift, $mode);
    } else {
        $error = "Masukkan teks untuk Caesar Cipher";
    }
}

// Handle XOR
elseif ($action == 'xor') {
    $text = $_POST['xor_text'] ?? '';
    $key = $_POST['xor_key'] ?? '';
    $mode = $_POST['xor_mode'] ?? 'encrypt';
    if ($text !== '' && $key !== '') {
        if ($mode == 'encrypt') {
            $result = xorCipher($text, $key);
        } else {
            $result = xorDecrypt($text, $key);
        }
    } else {
        $error = "Masukkan teks dan kunci untuk XOR";
    }
}

// Handle SHA-256
elseif ($action == 'sha256') {
    $text = $_POST['sha_text'] ?? '';
    if ($text !== '') {
        $result = hash('sha256', $text);
    } else {
        $error = "Masukkan teks untuk di-hash";
    }
}

// Handle RSA Encrypt
elseif ($action == 'rsa_encrypt') {
    $text = $_POST['rsa_text'] ?? '';
    $publicKey = $_SESSION['rsa_public'] ?? '';
    if ($text !== '' && $publicKey) {
        $result = rsaEncrypt($text, $publicKey);
    } elseif (!$publicKey) {
        $error = "Generate RSA keys terlebih dahulu!";
    } else {
        $error = "Masukkan teks untuk dienkripsi";
    }
}

// Handle RSA Decrypt
elseif ($action == 'rsa_decrypt') {
    $cipher = $_POST['rsa_cipher'] ?? '';
    $privateKey = $_SESSION['rsa_private'] ?? '';
    if ($cipher !== '' && $privateKey) {
        $result = rsaDecrypt($cipher, $privateKey);
    } elseif (!$privateKey) {
        $error = "Generate RSA keys terlebih dahulu!";
    } else {
        $error = "Masukkan ciphertext untuk didekripsi";
    }
}

// Handle Digital Signature
elseif ($action == 'sign') {
    $text = $_POST['sign_text'] ?? '';
    $privateKey = $_SESSION['rsa_private'] ?? '';
    if ($text !== '' && $privateKey) {
        $signature = signDocument($text, $privateKey);
        $_SESSION['last_sign_text'] = $text;
        $_SESSION['last_signature'] = $signature;
        $result = $signature;
    } elseif (!$privateKey) {
        $error = "Generate RSA keys terlebih dahulu untuk signature!";
    } else {
        $error = "Masukkan teks untuk ditandatangani";
    }
}

// Handle Verify
elseif ($action == 'verify') {
    $text = $_POST['verify_text'] ?? '';
    $signature = $_POST['verify_sig'] ?? '';
    $publicKey = $_SESSION['rsa_public'] ?? '';
    if ($text !== '' && $signature !== '' && $publicKey) {
        $isValid = verifySignature($text, $signature, $publicKey);
        $result = $isValid ? "VALID - Dokumen asli" : "INVALID - Dokumen telah diubah";
    } elseif (!$publicKey) {
        $error = "Generate RSA keys terlebih dahulu!";
    } else {
        $error = "Masukkan teks dan signature untuk verifikasi";
    }
}
?>

<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>UTS KRIPTOGRAFI</title>
    <style>
        * { box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            margin: 0;
            padding: 20px;
            min-height: 100vh;
        }
        .container { max-width: 1200px; margin: 0 auto; }
        h1 { text-align: center; color: #fff; margin-bottom: 10px; font-size: 2rem; }
        .subtitle { text-align: center; color: #a0a0c0; margin-bottom: 30px; }
        
        /* Menu Grid - Tanpa Icon, Tulisan di Tengah */
        .menu-grid {
            display: grid;
            grid-template-columns: repeat(5, 1fr);
            gap: 20px;
            margin-bottom: 30px;
        }
        .menu-card {
            background: rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            border-radius: 12px;
            padding: 20px 15px;
            text-align: center;
            cursor: pointer;
            transition: all 0.3s ease;
            border: 1px solid rgba(255,255,255,0.2);
            display: flex;
            align-items: center;
            justify-content: center;
            min-height: 80px;
        }
        .menu-card:hover { 
            background: rgba(255,255,255,0.2); 
            transform: translateY(-3px); 
        }
        .menu-card.active { 
            background: linear-gradient(135deg, #c00 0%, #c00 100%); 
            border-color: transparent; 
        }
        /* Hilangkan icon, hanya teks */
        .menu-icon { 
            display: none; 
        }
        .menu-title { 
            color: white; 
            font-weight: bold; 
            font-size: 1rem;
            text-align: center;
        }
        
        .panel {
            background: white;
            border-radius: 20px;
            padding: 25px;
            box-shadow: 0 20px 40px rgba(0,0,0,0.3);
            margin-bottom: 20px;
        }
        .panel h2 { 
            margin-top: 0; 
            color: #333; 
            border-bottom: 2px solid #667eea; 
            padding-bottom: 10px; 
        }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; color: #555; }
        input, textarea, select {
            width: 100%;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 8px;
            font-size: 14px;
            font-family: monospace;
        }
        textarea { resize: vertical; min-height: 80px; }
        button {
            background: linear-gradient(135deg, #22863a 0%, #22863a 100%);
            color: white;
            border: none;
            padding: 12px 24px;
            border-radius: 8px;
            cursor: pointer;
            font-size: 16px;
            font-weight: bold;
            margin-right: 10px;
            margin-top: 5px;
        }
        button:hover { opacity: 0.9; transform: scale(1.02); }
        .result-area {
            background: #f0f4ff;
            border-radius: 12px;
            padding: 15px;
            margin-top: 20px;
            border-left: 4px solid #667eea;
        }
        .result-area pre {
            white-space: pre-wrap;
            word-wrap: break-word;
            margin: 0;
            font-family: monospace;
            max-height: 300px;
            overflow: auto;
        }
        .error { background: #fee; color: #c00; border-left-color: #c00; }
        .info { background: #e7f3ff; color: #0066cc; border-left-color: #0066cc; font-size: 0.9rem; margin-bottom: 15px; padding: 10px; border-radius: 8px; }
        .success-info { background: #e6ffed; color: #22863a; border-left-color: #28a745; }
        .key-display { background: #2d2d2d; color: #00ff00; padding: 15px; border-radius: 8px; font-family: monospace; font-size: 12px; overflow-x: auto; margin-top: 10px; }
        hr { margin: 20px 0; }
        .footer { text-align: center; color: #888; margin-top: 30px; }
        
        @media (max-width: 768px) {
            .menu-grid { 
                grid-template-columns: repeat(2, 1fr); 
                gap: 15px;
            }
            button { width: 100%; margin-bottom: 10px; }
        }
        @media (max-width: 480px) {
            .menu-grid { 
                grid-template-columns: 1fr; 
            }
        }
    </style>
</head>
<body>
<div class="container">
    <h1>Proyek PjBL</h1>
    <div class="subtitle">Kriptografi</div>

    <!-- Menu Grid - Hanya Teks, Tanpa Icon, Posisi Tengah -->
    <div class="menu-grid">
        <div class="menu-card" data-tool="caesar">
            <div class="menu-title">Caesar Cipher</div>
        </div>
        <div class="menu-card" data-tool="xor">
            <div class="menu-title">XOR Cipher</div>
        </div>
        <div class="menu-card" data-tool="sha256">
            <div class="menu-title">SHA-256 Hash</div>
        </div>
        <div class="menu-card" data-tool="rsa">
            <div class="menu-title">RSA</div>
        </div>
        <div class="menu-card" data-tool="signature">
            <div class="menu-title">Digital Signature</div>
        </div>
    </div>

    <?php if ($infoMessage): ?>
        <div class="panel success-info">ℹ️ <?php echo htmlspecialchars($infoMessage); ?></div>
    <?php endif; ?>

    <?php if ($error): ?>
        <div class="panel error"><strong>⚠️ Error:</strong> <?php echo htmlspecialchars($error); ?></div>
    <?php endif; ?>

    <?php if ($showKeys): ?>
        <div class="panel">
            <h3>Public Key</h3>
            <div class="key-display"><?php echo nl2br(htmlspecialchars($publicKeyDisplay)); ?></div>
            <h3>Private Key</h3>
            <div class="key-display"><?php echo nl2br(htmlspecialchars($privateKeyDisplay)); ?></div>
        </div>
    <?php endif; ?>

    <?php if ($result !== '' && !$showKeys): ?>
        <div class="panel result-area">
            <strong>Hasil:</strong>
            <pre><?php echo htmlspecialchars($result); ?></pre>
        </div>
    <?php endif; ?>

    <!-- Panel Caesar Cipher -->
    <div id="panel-caesar" class="panel" style="display: none;">
        <h2>Caesar Cipher</h2>
        <form method="POST">
            <input type="hidden" name="action" value="caesar">
            <div class="form-group"><label>Teks:</label><textarea name="caesar_text" placeholder="Masukkan teks..."></textarea></div>
            <div class="form-group"><label>Shift (1-25):</label><input type="number" name="caesar_shift" min="1" max="25" value="3"></div>
            <div class="form-group"><label>Mode:</label><select name="caesar_mode"><option value="encrypt">Enkripsi</option><option value="decrypt">Dekripsi</option></select></div>
            <button type="submit">Jalankan</button>
        </form>
    </div>

    <!-- Panel XOR Cipher -->
    <div id="panel-xor" class="panel" style="display: none;">
        <h2>XOR Cipher (bin2hex)</h2>
        <form method="POST">
            <input type="hidden" name="action" value="xor">
            <div class="form-group"><label>Teks / Hex (untuk dekripsi):</label><textarea name="xor_text" placeholder="Masukkan teks..."></textarea></div>
            <div class="form-group"><label>Kunci:</label><input type="text" name="xor_key" placeholder="Kunci rahasia"></div>
            <div class="form-group"><label>Mode:</label><select name="xor_mode"><option value="encrypt">Enkripsi (teks → hex)</option><option value="decrypt">Dekripsi (hex → teks)</option></select></div>
            <button type="submit">Jalankan</button>
        </form>
    </div>

    <!-- Panel SHA-256 -->
    <div id="panel-sha256" class="panel" style="display: none;">
        <h2>SHA-256 Hash Generator</h2>
        <form method="POST">
            <input type="hidden" name="action" value="sha256">
            <div class="form-group"><label>Teks:</label><textarea name="sha_text" placeholder="Masukkan teks untuk di-hash..."></textarea></div>
            <button type="submit">Generate Hash</button>
        </form>
    </div>

    <!-- Panel RSA -->
    <div id="panel-rsa" class="panel" style="display: none;">
        <h2>RSA Generator</h2>
        <form method="POST" style="margin-bottom: 20px;">
            <input type="hidden" name="action" value="rsa_gen">
            <button type="submit">Generate Key Pair</button>
        </form>
        
        <?php if (isset($_SESSION['rsa_public'])): ?>
            <div class="info">✅ Kunci tersedia | Mode: <?php echo $_SESSION['rsa_mode'] ?? 'unknown'; ?></div>
        <?php else: ?>
            <div class="info">⚠️ Klik "Generate Key Pair" terlebih dahulu.</div>
        <?php endif; ?>
        
        <hr>
        <h3>Enkripsi dengan Public Key</h3>
        <form method="POST">
            <input type="hidden" name="action" value="rsa_encrypt">
            <div class="form-group"><label>Teks:</label><textarea name="rsa_text" placeholder="Teks rahasia..."></textarea></div>
            <button type="submit">Enkripsi → Base64</button>
        </form>
        
        <h3>Dekripsi dengan Private Key</h3>
        <form method="POST">
            <input type="hidden" name="action" value="rsa_decrypt">
            <div class="form-group"><label>Ciphertext (base64):</label><textarea name="rsa_cipher" placeholder="Hasil enkripsi base64..."></textarea></div>
            <button type="submit">Dekripsi</button>
        </form>
    </div>

    <!-- Panel Digital Signature -->
    <div id="panel-signature" class="panel" style="display: none;">
        <h2>Digital Signature (Sign & Verify)</h2>
        <?php if (!isset($_SESSION['rsa_public'])): ?>
            <div class="info">⚠️ Generate RSA keys di tab RSA terlebih dahulu.</div>
        <?php endif; ?>
        
        <h3>Sign Dokumen</h3>
        <form method="POST">
            <input type="hidden" name="action" value="sign">
            <div class="form-group"><label>Dokumen / Teks:</label><textarea name="sign_text" placeholder="Teks yang akan ditandatangani..."></textarea></div>
            <button type="submit" <?php echo !isset($_SESSION['rsa_private']) ? 'disabled' : ''; ?>>Tanda Tangani</button>
        </form>
        
        <hr>
        <h3>Verifikasi Signature</h3>
        <form method="POST">
            <input type="hidden" name="action" value="verify">
            <div class="form-group"><label>Dokumen:</label><textarea name="verify_text" placeholder="Teks asli..."></textarea></div>
            <div class="form-group"><label>Signature (base64):</label><textarea name="verify_sig" placeholder="Signature dari hasil sign..."></textarea></div>
            <button type="submit" <?php echo !isset($_SESSION['rsa_public']) ? 'disabled' : ''; ?>>Verifikasi</button>
        </form>
    </div>

</div>

<script>
    const tools = ['caesar', 'xor', 'sha256', 'rsa', 'signature'];
    function showPanel(tool) {
        tools.forEach(t => { 
            const panel = document.getElementById(`panel-${t}`); 
            if (panel) panel.style.display = 'none'; 
        });
        const activePanel = document.getElementById(`panel-${tool}`);
        if (activePanel) activePanel.style.display = 'block';
        document.querySelectorAll('.menu-card').forEach(card => {
            card.classList.remove('active');
            if (card.dataset.tool === tool) card.classList.add('active');
        });
    }
    document.querySelectorAll('.menu-card').forEach(card => {
        card.addEventListener('click', () => showPanel(card.dataset.tool));
    });
    showPanel('caesar');
</script>
</body>
</html>