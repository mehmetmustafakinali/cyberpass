# CyberPass

## Dijital Kriptografi ve Eğitim Laboratuvarı

CyberPass, şifreleme algoritmalarını öğrenmek ve uygulamak için geliştirilmiş web tabanlı bir platformdur. Kullanıcılar metinleri farklı yöntemlerle şifreleyebilir, çözebilir ve her algoritmanın arkasındaki mantığı öğrenebilir.

---

## Ne İşe Yarar

- Metinleri farklı algoritmalarla şifreleyip çözebilirsiniz
- Her algoritmanın nasıl çalıştığını Bilgi Merkezi'nden öğrenebilirsiniz
- Yapay zeka destekli chatbot ile kriptografi hakkında soru sorabilirsiniz

---

## Kullanılan Teknolojiler

| Teknoloji | Kullanım Amacı |
|-----------|---------------|
| **PHP 8.1+** | Sunucu tarafı işlemler |
| **CodeIgniter 4** | PHP framework (MVC yapısı, routing, API) |
| **HTML / CSS / JavaScript** | Arayüz ve kullanıcı etkileşimi |
| **CryptoJS** | Şifreleme ve hash işlemleri (AES, DES, SHA-256 vb.) |
| **Marked.js** | Markdown metinleri HTML'e çevirmek için |
| **Groq API (LLaMA 3.3)** | Yapay zeka chatbot motoru |
| **Google Fonts (Inter, Orbitron)** | Arayüz tipografisi |

---

## Özellikler

### Şifreleme Algoritmaları

**Encoding (Kodlama):**
Base64, Base32, Base58, Hexadecimal, Binary, Octal, ASCII Decimal, HTML Entities, Unicode Escape, URL Encode, A1Z26

**Klasik Şifreler:**
Caesar, Vigenère, Atbash, Affine, Rail Fence, Morse, Playfair, Beaufort, ROT13

**Simetrik Şifreleme:**
AES-256, DES, 3DES, Rabbit, RC4

**Araçlar:**
XOR işlemleri, PBKDF2 anahtar türetme

### Bilgi Merkezi

Herhangi bir algoritma seçildiğinde sağ panelde o algoritmanın çalışma mantığı, gerçek hayat örneği ve güvenlik seviyesi gösterilir.

### AI Chatbot (CyberPass Tutor)

Sağ alttaki chatbot butonu ile açılır. Kriptografi, şifreleme yöntemleri ve siber güvenlik hakkında Türkçe sorular sorabilirsiniz. Groq API üzerinden LLaMA 3.3 modeli ile çalışır.

---

## Kurulum

1. **XAMPP** veya PHP 8.1+ destekleyen bir yerel sunucu kurun
2. Proje dosyalarını `htdocs/takip` klasörüne kopyalayın
3. Tarayıcıdan `localhost/takip` adresine gidin

> **Not:** CodeIgniter'ın giriş noktası `public/index.php`'dir. Laboratuvar arayüzü ana dizindeki `index.html` üzerinden çalışır.

---

## Proje Yapısı

```
takip/
├── index.html              # Ana arayüz (tüm frontend burada)
├── app/
│   ├── Controllers/
│   │   └── AiController.php  # AI chatbot API endpoint'i
│   ├── Config/
│   │   ├── Routes.php        # API route tanımları
│   │   └── Filters.php       # CORS ve güvenlik filtreleri
├── public/
│   └── index.php             # CodeIgniter giriş noktası
└── README.md
```

---

## Lisans

Bu proje eğitim amaçlı geliştirilmiştir.

© 2024 CyberPass
