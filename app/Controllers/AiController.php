<?php

namespace App\Controllers;

use CodeIgniter\RESTful\ResourceController;

class AiController extends ResourceController
{
    protected $format = 'json';
    
    private string $groqApiKey;
    private string $groqApiUrl = 'https://api.groq.com/openai/v1/chat/completions';

    public function __construct()
    {
        parent::__construct();
        $this->groqApiKey = env('GROQ_API_KEY', '');
    }


    // Yaygın şifreler sözlüğü (dictionary attack için)
    private array $commonPasswords = [
        'admin', 'password', '123456', '12345678', '1234', 'qwerty', 'abc123',
        'monkey', 'master', 'dragon', 'login', 'princess', 'letmein', 'welcome',
        'shadow', 'sunshine', 'trustno1', 'iloveyou', 'batman', 'football',
        'charlie', 'donald', 'password1', 'password123', 'baseball', 'access',
        '696969', 'mustang', 'michael', 'soccer', 'test', 'pass', 'killer',
        'hockey', 'george', 'pepper', 'daniel', 'robert', 'joshua', 'starwars',
        'silver', 'dallas', 'andrea', 'buster', 'tiger', 'thomas', 'cheese',
        'matrix', 'freedom', 'whatever', 'ninja', 'hello', 'amanda', 'loveme',
        'nicole', 'jessica', 'jennifer', 'michelle', 'summer', 'flower',
        'root', 'toor', 'admin123', 'administrator', 'user', 'guest', 'default',
        'server', 'linux', 'ubuntu', 'windows', 'oracle', 'mysql', 'database',
        '111111', '000000', '123123', '654321', '666666', '121212', '112233',
        '1q2w3e', 'qwerty123', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm',
        'abc', 'abcdef', 'abcdefg', 'a1b2c3', 'aaa', 'bbb', 'ccc',
        'secret', 'love', 'god', 'sex', 'money', 'power', 'people',
        'computer', 'internet', 'hacker', 'cyber', 'security',
        'turkey', 'turkiye', 'istanbul', 'ankara', 'galatasaray', 'fenerbahce',
        'besiktas', 'trabzonspor', 'sifre', 'parola', 'merhaba', 'selam',
        'superman', 'spiderman', 'ironman', 'captain', 'marvel',
        'apple', 'google', 'facebook', 'twitter', 'amazon', 'tesla',
        'changeme', 'passwd', 'pass123', 'test123', '1234567890',
        'asdf', '1234567', 'admin1', 'admin12',
        'admin1234', 'root123', 'toor123', 'demo', 'temp', 'temp123',
        'john', 'mike', 'david', 'james', 'richard', 'joseph', 'william',
        '2024', '2025', '2026', 'january', 'monday', 'spring',
        'alpha', 'beta', 'gamma', 'delta', 'omega',
        'one', 'two', 'three', 'four', 'five',
        'red', 'blue', 'green', 'black', 'white',
        'cat', 'dog', 'fish', 'bird', 'lion',
        'mars', 'venus', 'earth', 'moon', 'star', 'sun',
        'coffee', 'pizza', 'burger', 'cookie', 'banana',
        'music', 'guitar', 'piano', 'dance', 'movie',
    ];

    /**
     * Metnin okunabilir (human-readable) olup olmadığını kontrol et
     */
    private function isReadable(string $text): bool
    {
        if (empty($text)) return false;
        // Yazdırılabilir ASCII + Türkçe karakterler oranı
        $printable = preg_match_all('/[\x20-\x7E\xC0-\xFF]/u', $text);
        $ratio = $printable / max(strlen($text), 1);
        return $ratio > 0.8;
    }

    /**
     * Hash türünü karakter uzunluğuna göre algıla
     */
    private function detectHashType(string $input): ?string
    {
        $clean = strtolower(trim($input));
        if (!preg_match('/^[a-f0-9]+$/', $clean)) return null;

        $map = [
            32  => 'md5',
            40  => 'sha1',
            64  => 'sha256',
            96  => 'sha384',
            128 => 'sha512',
        ];

        return $map[strlen($clean)] ?? null;
    }

    /**
     * Yerleşik sözlük saldırısı ile hash kırma
     */
    private function crackHash(string $hash, string $hashType): ?string
    {
        $hash = strtolower(trim($hash));
        foreach ($this->commonPasswords as $pw) {
            if (hash($hashType, $pw) === $hash) return $pw;
            if (hash($hashType, strtoupper($pw)) === $hash) return strtoupper($pw);
            if (hash($hashType, ucfirst($pw)) === $hash) return ucfirst($pw);
        }
        return null;
    }

    /**
     * ÇOK KATMANLI OTOMATİK ŞİFRE ÇÖZÜCÜ (Auto Multi-Layer Decoder)
     * Hex → Base64 → URL Encode → vs. katmanlarını sırayla çözer
     * Simetrik şifreleme (AES/DES/Fernet) tespiti yapar
     */
    private function autoDecodeMultiLayer(string $input, int $maxDepth = 10): array
    {
        $steps = [];
        $current = trim($input);
        $depth = 0;
        $symmetricDetected = null;

        // Simetrik şifreleme imzası kontrolü (decode öncesi)
        // CryptoJS çıktısı: U2FsdGVkX ile başlar (Base64 of "Salted__")
        // AES, DES, 3DES, Blowfish, RC4 hepsi aynı formatı kullanır
        if (preg_match('/^U2FsdGVkX/', $current)) {
            $symmetricDetected = 'Simetrik Şifreleme (AES / DES / 3DES / Blowfish / RC4 - CryptoJS)';
        }
        // Fernet çıktısı: gAAAAA ile başlar
        elseif (preg_match('/^gAAAAA/', $current)) {
            $symmetricDetected = 'Fernet';
        }

        // Eğer simetrik şifreleme imzası bulduysa, decode denemeye gerek yok
        if ($symmetricDetected !== null) {
            return [
                'finalResult' => $current,
                'steps' => [],
                'totalLayers' => 0,
                'symmetricDetected' => $symmetricDetected
            ];
        }

        while ($depth < $maxDepth) {
            $decoded = null;
            $method = null;

            // 1. Hex kontrolü (sadece hex karakterleri ve çift uzunluk)
            if (preg_match('/^[a-fA-F0-9]+$/', $current) && strlen($current) % 2 === 0 && strlen($current) >= 4) {
                $hashType = $this->detectHashType($current);
                if ($hashType !== null) {
                    break;
                }
                $tryHex = @hex2bin($current);
                if ($tryHex !== false && $this->isReadable($tryHex)) {
                    $decoded = $tryHex;
                    $method = 'Hexadecimal (HEX)';
                }
            }

            // 2. Base64 kontrolü
            if ($decoded === null && preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $current) && strlen($current) >= 4 && strlen($current) % 4 === 0) {
                $tryB64 = @base64_decode($current, true);
                if ($tryB64 !== false && $tryB64 !== $current && strlen($tryB64) > 0) {
                    if ($this->isReadable($tryB64) || preg_match('/^[a-fA-F0-9]+$/', $tryB64) || preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $tryB64)) {
                        $decoded = $tryB64;
                        $method = 'Base64';
                    } else {
                        // Base64 decode edildi ama okunamaz binary çıktı → Simetrik şifreleme!
                        // "Salted__" kontrolü (CryptoJS imzası binary içinde)
                        if (substr($tryB64, 0, 8) === 'Salted__') {
                            $symmetricDetected = 'Simetrik Şifreleme (AES / DES / 3DES / Blowfish / RC4 - CryptoJS)';
                        } else {
                            $symmetricDetected = 'Simetrik Şifreleme (AES/DES/3DES/Blowfish)';
                        }
                        break;
                    }
                }
            }

            // 3. URL Encode kontrolü
            if ($decoded === null && preg_match('/%[0-9A-Fa-f]{2}/', $current)) {
                $tryUrl = urldecode($current);
                if ($tryUrl !== $current) {
                    $decoded = $tryUrl;
                    $method = 'URL Encoding';
                }
            }

            // 4. Binary kontrolü (0 ve 1 + boşluk)
            if ($decoded === null && preg_match('/^[01\s]+$/', $current)) {
                $parts = preg_split('/\s+/', trim($current));
                $tryBin = '';
                $valid = true;
                foreach ($parts as $part) {
                    if (strlen($part) === 8) {
                        $char = chr(bindec($part));
                        if ($char !== false) {
                            $tryBin .= $char;
                        } else {
                            $valid = false;
                            break;
                        }
                    } else {
                        $valid = false;
                        break;
                    }
                }
                if ($valid && !empty($tryBin) && $this->isReadable($tryBin)) {
                    $decoded = $tryBin;
                    $method = 'Binary (İkili Kod)';
                }
            }

            // Hiçbir yöntem çözemediyse döngüden çık
            if ($decoded === null || $method === null) {
                break;
            }

            $steps[] = [
                'layer' => $depth + 1,
                'method' => $method,
                'input' => $current,
                'output' => $decoded
            ];

            $current = $decoded;
            $depth++;
        }

        return [
            'finalResult' => $current,
            'steps' => $steps,
            'totalLayers' => count($steps),
            'symmetricDetected' => $symmetricDetected
        ];
    }

    public function ask()
    {
        try {
            $request = $this->request->getJSON();
            if ($request === null) {
                $rawBody = $this->request->getBody();
                $request = json_decode($rawBody);
            }

            $message = isset($request->message) ? $request->message : '';
            $mode = isset($request->mode) ? $request->mode : 'chat';

            if (empty($message)) {
                return $this->respond(['error' => 'Analiz edilecek bir metin veya soru göndermelisiniz.'], 400);
            }

            if ($mode === 'scan') {
                $cleanInput = trim($message);

                // ADIM 1: Hash kontrolü
                $hashType = $this->detectHashType($cleanInput);
                
                if ($hashType !== null) {
                    // Hash algılandı - sözlük saldırısıyla kır
                    $crackedResult = $this->crackHash($cleanInput, $hashType);

                    if ($crackedResult !== null) {
                        // Hash kırıldı!
                        $systemPrompt = "Sen CyberPass Analiz Merkezi yapay zekasısın. Türkçe yanıt ver. Markdown formatı kullan. Kısa ve net ol.";
                        $userMessage = "Aşağıdaki hash başarıyla kırıldı:

**TEŞHİS:** " . strtoupper($hashType) . " hash algoritması
**Hash:** `" . $cleanInput . "`
**ÇÖZÜM:** `" . $crackedResult . "`
Yöntem: Sözlük saldırısı (dictionary attack) ile kırıldı.

Lütfen bu bilgiyi profesyonel bir rapor formatında sun ve " . strtoupper($hashType) . " algoritmasının nasıl çalıştığını kısaca anlat.";
                    } else {
                        // Hash kırılamadı
                        $systemPrompt = "Sen CyberPass Analiz Merkezi yapay zekasısın. Türkçe yanıt ver. Markdown formatı kullan. Kısa ve net ol.";
                        $userMessage = "Hash: `" . $cleanInput . "`
Tür: " . strtoupper($hashType) . "
Bu hash, yaygın şifre sözlüğümüzde bulunamadı. Güçlü bir şifre kullanılmış.

Rapor formatında sun: TEŞHİS, ÇÖZÜM durumu, MANTIK (algoritma nasıl çalışır).";
                    }
                } else {
                    // ADIM 2: Hash değil - çok katmanlı otomatik çözücüyü çalıştır
                    $decodeResult = $this->autoDecodeMultiLayer($cleanInput);

                    if ($decodeResult['symmetricDetected'] !== null) {
                        // Simetrik şifreleme tespit edildi!
                        $algo = $decodeResult['symmetricDetected'];
                        $systemPrompt = "Sen CyberPass Analiz Merkezi yapay zekasısın. Türkçe yanıt ver. Markdown formatı kullan. Kısa ve net ol.";
                        $userMessage = "Aşağıdaki şifreli metin analiz edildi:

**Girdi:** `" . $cleanInput . "`

**TEŞHİS:** Bu metin **" . $algo . "** simetrik şifreleme algoritması ile şifrelenmiştir.
**ÇÖZÜM:** Simetrik şifreleme anahtarsız çözülemez. Bu şifreyi çözmek için şifreleme sırasında kullanılan anahtar (key/password) gereklidir.
**MANTIK:** " . $algo . " algoritmasının nasıl çalıştığını, neden anahtarsız çözülemediğini ve güvenlik seviyesini kısaca anlat.";
                    } elseif ($decodeResult['totalLayers'] > 0) {
                        // Katmanlar çözüldü! Adımları AI'ya gönder
                        $stepsText = "";
                        foreach ($decodeResult['steps'] as $step) {
                            $stepsText .= "Katman " . $step['layer'] . ": **" . $step['method'] . "** ile çözüldü → `" . $step['output'] . "`\n";
                        }

                        $systemPrompt = "Sen CyberPass Analiz Merkezi yapay zekasısın. Türkçe yanıt ver. Markdown formatı kullan. Kısa, net ve profesyonel ol.";
                        $userMessage = "Aşağıdaki şifreli metin başarıyla çözüldü:

**Girdi:** `" . $cleanInput . "`

**Çözüm Adımları (katman katman):**
" . $stepsText . "
**Nihai Sonuç (Orijinal Metin):** `" . $decodeResult['finalResult'] . "`

Toplam **" . $decodeResult['totalLayers'] . " katman** şifreleme tespit edildi ve çözüldü.

Lütfen bu bilgiyi TEŞHİS / ÇÖZÜM / MANTIK formatında profesyonel bir rapor olarak sun. Her katmandaki şifreleme yönteminin ne olduğunu kısaca açıkla.";
                    } else {
                        // Otomatik çözücü de çözemedi - AI'ya doğrudan gönder
                        $systemPrompt = "Sen CyberPass Analiz Merkezi yapay zekasısın. Sana verilen şifreli metni analiz et ve çöz. Doğal ve zeki bir yapay zeka gibi davran. Türkçe yanıt ver.
Cevap formatı:
1. **TEŞHİS:** Hangi algoritma/format?
2. **ÇÖZÜM:** Çözülmüş metin
3. **MANTIK:** Bu şifreleme nasıl çalışır?
Markdown kullan, kısa ve net ol.";
                        $userMessage = $message;
                    }
                }
            } else {
                // Chat modu
                $systemPrompt = "Sen 'CyberPass Tutor' adında arkadaş canlısı ve uzman bir kriptografi eğitmenisin. Kullanıcının sorduğu kriptoloji veya siber güvenlik sorularına anlaşılır, eğitici ve Türkçe yanıtlar ver. Bilmediğin veya kriptografi dışı konularda nazikçe konuya dönmeyi teklif et.";
                $userMessage = $message;
            }

            // Groq API'ye istek atma
            $client = \Config\Services::curlrequest();
            
            $response = $client->post($this->groqApiUrl, [
                'headers' => [
                    'Authorization' => 'Bearer ' . $this->groqApiKey,
                    'Content-Type'  => 'application/json'
                ],
                'json' => [
                    'model' => 'llama-3.3-70b-versatile',
                    'messages' => [
                        ['role' => 'system', 'content' => $systemPrompt],
                        ['role' => 'user', 'content' => $userMessage]
                    ],
                    'temperature' => 0.3,
                    'max_tokens' => 1500
                ],
                'verify' => false,
                'http_errors' => false
            ]);

            $httpCode = $response->getStatusCode();
            $body = $response->getBody();

            if ($httpCode !== 200) {
                return $this->respond(['error' => 'API Servisi Hata Verdi (HTTP ' . $httpCode . '): ' . $body], 200);
            }

            $responseData = json_decode($body, true);
            
            $reply = "Üzgünüm, şu an analiz yapamıyorum. Lütfen daha sonra tekrar deneyin.";
            if (isset($responseData['choices'][0]['message']['content'])) {
                $reply = $responseData['choices'][0]['message']['content'];
            }

            return $this->respond(['reply' => $reply]);

        } catch (\Exception $e) {
            return $this->respond(['error' => 'Sunucu İç Hatası: ' . $e->getMessage()], 200);
        }
    }
}
