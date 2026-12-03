# Gungnir — brand kit

## Konsep

Gungnir adalah tombak Odin: selalu mengenai sasarannya. Mark-nya adalah rune **Tiwaz** (ᛏ)
yang diasah menjadi mata tombak, dengan **haft emas** sebagai bilah tombaknya.

Maknanya untuk produk: satu arah, tanpa meleset — routing yang tepat sasaran, request yang
tidak pernah salah alamat. Haft emas adalah satu-satunya aksen hangat di seluruh sistem,
dipakai juga pada huruf **I** di wordmark ("shaft" tombak).

Wordmark digambar sebagai path geometris (bukan font), jadi bentuknya identik di semua mesin.

## File

| File | Pakai untuk |
| --- | --- |
| `logo.svg` | Lockup utama di latar terang (teks `#0B1220`) |
| `logo-inverse.svg` | Lockup di latar gelap (teks `#F5F8FA`) |
| `logo-mark.svg` | Mark berwarna, latar transparan |
| `logo-mark-mono.svg` | Mark satu warna (print, watermark, favicon monokrom) |
| `icon.svg` | Ikon aplikasi 512 px, rounded square navy |
| `favicon.svg` / `favicon.ico` | Favicon 32 px / 16-32-48 px |
| `png/` | Ekspor raster: `logo-1600`, `logo-1600-inverse`, `mark-512/1024`, `icon-128/192/256/512/1024`, `apple-touch-icon-180`, `favicon-32` |

Semua berkas SVG memakai `viewBox`, jadi bisa diskalakan bebas tanpa kehilangan ketajaman.

## Palet

| Nama | Hex | Pakai |
| --- | --- | --- |
| Void | `#080D18` | Latar paling gelap |
| Navy | `#0B1220` | Latar utama gelap, tinta utama terang |
| Deep Navy | `#141D31` | Gradien latar ikon (atas) |
| Fjord Cyan | `#2DD4D4` | Warna merek utama |
| Ice Mint | `#8CF7EA` | Ujung tombak, highlight |
| Deep Teal | `#0C6E86` | Ujung gradien, lapisan sekunder |
| Rune Gold | `#E0A94A` | Aksen tunggal (huruf I, haft) |
| Haft Gold | `#EBB868` → `#C1862F` | Gradien haft |
| Mist | `#F5F8FA` | Teks di latar gelap |

Rasio pemakaian: ±80% navy/terang, 15% cyan, 5% emas. Emas jangan dipakai sebagai warna
permukaan besar — nilainya justru karena langka.

## Tipografi

- **UI & judul:** Inter (600/700), tracking normal.
- **Kode, konfigurasi, terminal:** JetBrains Mono.
- Wordmark sendiri adalah gambar, bukan teks: jangan mengetik "GUNGNIR" dengan font untuk
  menggantikannya.

## Aturan pakai

- **Ruang kosong:** minimal selebar haft (≈ 1/8 tinggi mark) di semua sisi.
- **Ukuran minimum:** ikon 16 px; lockup 96 px lebar. Di bawah itu pakai mark/ikon saja.
- **Latar terang:** `logo.svg`. **Latar gelap:** `logo-inverse.svg` atau `icon.svg`.
- **Satu warna:** `logo-mark-mono.svg`, ganti `#0B1220` dengan satu tinta.
- Jangan memiringkan, meregangkan, memberi bayangan/glow, atau mengubah gradien mark.
- Jangan menaruh mark di atas foto ramai tanpa bidang navy solid di belakangnya.

## Pemasangan favicon

```html
<link rel="icon" href="/favicon.ico" sizes="32x32">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon-180.png">
```
