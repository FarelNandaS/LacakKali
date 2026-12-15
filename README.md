# 🔍 LacakKali

Aplikasi / Program OSINT all in one sederhana dimana anda bisa melakukan scan username, ip, phone, dll.

### ✨ Fitur Utama:
* **Username & Social Footprint:** Mengecek 50+ situr sosial media dengan username yang sudah di berikan.
* **Domain Recon :** Memberikan info soal domain seperti ip, whois, dan certifite tranparant dari domain yang di berikan.
* **Email & Breach Intelligence :** Memberikan lookup email dari email yang di beriakan.
* **Metadata & File Forensics :** Memberikan file integrity hash dan metadata dari file yang di berikan.
* **Phone Number Scan :** Memberikan data seperti negara dan provider dari nomer telephone yang di berikan.
* **IP Scan :** Memberikan data seperti IP sertificate, reserve DNS, geolocation, dan common port scan.

## ⚙ Reruirements
- Python 3.13.0

## 💻 Cara Clone & Menjalankan

1. **clone repositori**
    ```bash
    git clone https://github.com/FarelNandaS/LacakKali.git
    cd LacakKali

2. **Buat & Aktifkan Virtual Environment**
    ```bash
    #windows (powershell)
    python -m venv env
    .\env\Scripts\activate

    #linux / macOS
    python3 -m venv env
    source env/bin/activate

3. **Install Dependensi**
    ```bash
    pip install -r requirements.txt

4. **Jalankan Program**
    ```bash
    python main.py