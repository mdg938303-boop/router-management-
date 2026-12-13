# URMP — Phase 1–2

## ফোনে (Termux) লোকাল টেস্ট
    pkg install python rust binutils -y
    pip install -r requirements.txt
    export ADMIN_PASSWORD='কমপক্ষে-১০-অক্ষর' SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")
    uvicorn app.main:app --port 8000
ব্রাউজারে `http://localhost:8000` খুলে `admin` + তোমার পাসওয়ার্ড দিয়ে লগইন করো।

## GitHub → Render
1. GitHub-এ নতুন private repo বানিয়ে "Add file → Upload files" দিয়ে এই ফোল্ডারের সব ফাইল আপলোড করো (`.env`, `*.db` কখনো নয়)।
2. Render → New → **Blueprint** → repo বেছে নাও। `render.yaml` থেকে ওয়েব সার্ভিস ও PostgreSQL তৈরি হবে।
3. Render ড্যাশবোর্ডে `ADMIN_PASSWORD` বসাও (১০+ অক্ষর), তারপর Deploy। Render HTTPS নিজেই দেয়।
4. Render Pricing পেজে plan-এর দাম যাচাই করো (`render.yaml`-এ plan বদলানো যায়)।

## নিরাপত্তা (এই ফেজে)
bcrypt হ্যাশ, সাইন করা সেশন কুকি (HTTPS-only প্রোডাকশনে), CSRF হেডার চেক, লগইনে রেট লিমিট (৫ বার/৫ মিনিট), রোল-ভিত্তিক অনুমতি, অডিট লগ।
কোনো রাউটার কনফিগ পরিবর্তনের কোড এই ফেজে নেই।
