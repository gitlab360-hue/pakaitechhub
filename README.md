# PAK AI TechHub — website + live admin panel

## Cloudflare par live karna (recommended, sab kuch free plan par)

Ek hi jagah par: website, admin (Save dabate hi foran live), Expo leads (Excel), booking aur email. Na GitHub token, na Google Sheet.

**Zaroorat:** free Cloudflare account. Pehle se project ka folder `public` (ya `cloudflare-upload.zip`) tayyar hai; us mein `index.html`, `_worker.js`, `_routes.json` aur `voice/` hain.

1. **Database banayein:** Cloudflare dashboard → **Storage & Databases → D1 SQL database → Create** → naam `pakaitechub-db`. (Tables khud ban jate hain, kuch likhna nahi.)
2. **Project banayein:** **Workers & Pages → Create → Pages → Upload assets** → project name `pakaitechub` → `public` folder ya `cloudflare-upload.zip` upload karein → **Deploy**.
3. **Database jorein:** project → **Settings → Bindings → Add → D1 database** → Variable name **`DB`** (bilkul yehi) → `pakaitechub-db` chunein → Save.
4. **Admin password:** project → **Settings → Variables and secrets → Add** → Type **Secret**, name **`ADMIN_PASSWORD`**, value apna mazboot password → Save.
5. **Dobara deploy:** step 3 aur 4 ke baad **Deployments → Retry / ya wohi folder dobara upload** (bindings agle deploy se lagti hain).
6. Site kholein: `https://pakaitechub.pages.dev/#admin` → password daalein. **Settings → Email setup** mein apni Namecheap email aur uska password paste karein (host khud lag jata hai: mail.privateemail.com). **Test email** dabayein.

Ab admin se jo bhi **Save & Go Live** karein woh usi lamhe live hai, koi file dobara upload nahi karni. Expo ke leads: admin → **Leads & Expo** → **Download Excel**.

### Apna domain (pakaitechub.com) aur email

Namecheap se Cloudflare par domain lane ka sab se asan tareeqa (recommended):
1. Cloudflare → **Add a domain** → `pakaitechub.com` → Free plan. Cloudflare Namecheap ke maujooda DNS records khud scan karta hai.
2. **Zaroori:** Cloudflare ke DNS mein yeh email records hone chahiye (agar scan mein nahi aaye to khud add karein):
   - `MX` host `@` → `mx1.privateemail.com` priority 10
   - `MX` host `@` → `mx2.privateemail.com` priority 10
   - `TXT` host `@` → `v=spf1 include:spf.privateemail.com ~all`
   - Namecheap mein agar DKIM record (`default._domainkey`) hai to woh bhi copy karein.
   Inhein **DNS only** (grey cloud) rakhein. Inke baghair email band ho jayegi.
3. Namecheap → Domain List → Manage → **Nameservers → Custom DNS** → Cloudflare ke diye 2 nameservers paste karein.
4. Cloudflare → project (`pakaitechub`) → **Custom domains → Set up a custom domain** → `pakaitechub.com` (aur `www.pakaitechub.com`). SSL/HTTPS khud lag jata hai.
5. Nameserver badalne mein kuch ghante lag sakte hain. Is dauran purani site/email chalti rehti hai.

### Hadood (free plan)
- Website ke pages, images, CSS (static files) par koi limit nahi.
- Dynamic hissa (admin, forms, booking, config load) Cloudflare free plan mein **roz ke 100,000 requests** tak free hai. Har visitor aam taur par 1–2 requests karta hai. Agar kabhi limit paar ho jaye to site khulti rehti hai aur default content dikhati hai, sirf forms/admin ruk sakte hain. Paid plan ($5/mahina) mein limit 10 million hai.
- Admin se upload ki gayi image/audio 1.4 MB se chhoti honi chahiye (compress karein).
- Admin password badalna ho to Cloudflare mein `ADMIN_PASSWORD` badal kar dobara deploy karein.
- Email asli Namecheap server par abhi tak maine live test nahi kiya (local mock par pass hua). Pehli baar **Test email** zaroor chalayein.

---

## Doosra tareeqa: apne server par (Node.js)

Ek chhota Node.js server jo website serve karta hai, admin ki changes **foran live** save karta hai
(koi file dobara upload nahi karni), images/audio upload leta hai aur contact-form leads save + email karta hai.
Koi database, API key ya npm install nahi chahiye. Node 18+ chahiye.

## Chalane ka tareeqa

```bash
node server.js            # ya: npm start
```

Pehli baar chalane par console mein **admin password** print hota hai. Apna password khud set karna ho to:

```bash
ADMIN_PASSWORD='koi-mazboot-password' node server.js
```

Phir `http://localhost:3000` kholein. Admin ke liye footer mein "Admin" dabayein (ya URL ke aakhir mein `#admin`).

## Admin se kya badal sakte hain

General (brand, logo, colours) · Hero (text + image) · Contact & WhatsApp · Section headings · Show/Hide sections ·
Services · Solutions (image + price + link) · Categories · How it works · Stats · Academy · About (image, team photos) ·
Provider banner · FAQ · Voice agent (greeting, jawab, awaz ki speed/pitch, recorded audio) · Leads · Settings.

"Save & Go Live" dabate hi har visitor ko changes nazar aate hain.

## WhatsApp aur Email

* **WhatsApp:** Admin → *Contact, WhatsApp & Map* mein number likhein (`03001234567` ya `923001234567`). Floating button, hero button aur form ka "Send on WhatsApp" khud aa jate hain.
* **Email (Node server par) — sirf email + password paste karein:** Admin → *Settings → Email setup* mein apni mailbox ki email (jaise `info@pakaitechub.com`) aur uska password paste karein, *Save email settings* aur *Send test email* dabayein. Host/port khud set hota hai (`.com` domain ki email ke liye **Namecheap Private Email**: `mail.privateemail.com`, port 465 SSL; Gmail/Outlook/Zoho/Yahoo bhi auto-detect). Koi `npm install` nahi chahiye. Is se nayi enquiry/appointment par owner ko aur customer ko confirm/cancel par email jati hai.
  Gmail ke liye *App password* chahiye. Namecheap ke liye wahi password jo webmail login par chalta hai.
* **Email (GitHub Pages / static hosting):** wahan server nahi hota, isliye password kabhi save nahi hota. Contact form aur appointment request *FormSubmit.co* ke zariye aap ki *Contact email* (ya *Form enquiries kis email par aayen*) par aati hai. **Pehli baar** form ek dafa bhej kar us mailbox mein FormSubmit ki "Activate" email ka link dabana zaroori hai, uske baad har enquiry seedha inbox mein aati hai.
* Har lead Admin → *Leads* (server mode) ya browser mein bhi save hoti hai.

## Domain (pakaitechub.com, Namecheap) → GitHub Pages

1. Namecheap → Domain List → *Manage* → **Advanced DNS** → *Host Records*. Purane parking / URL-redirect records hata dein, aur ye add karein:
   * `A Record`, Host `@` → `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153` (4 alag records)
   * `CNAME Record`, Host `www` → `gitlab360-hue.github.io`
   * **MX / Private Email wale records na chherein** (warna email band ho jayegi). SPF ke liye `TXT @` = `v=spf1 include:spf.privateemail.com ~all`.
2. GitHub repo → **Settings → Pages → Custom domain** mein `pakaitechub.com` likh kar Save karein (repo mein `CNAME` file khud ban jati hai), phir *Enforce HTTPS* tick karein. DNS phailne mein 10 minute se kuch ghante lag sakte hain.
3. Is se pehle `pakaitechub.com` par jo purani site chal rahi hai wo replace ho jayegi, is liye DNS tab badlein jab naye site tayyar ho.
4. Admin → *Contact, WhatsApp & Map* → *Website address* mein `https://pakaitechub.com` likhein (search engines ke liye canonical link).

## Voice agent ki awaz (studio / neural voice)

Browser ki apni TTS awaz har device par alag aur robotic hoti hai, isliye site ab **pehle se bani hui neural awaz** (open-source Kokoro, offline, bina API key) ki MP3 files chalati hai: `voice/` folder (har jumle ki ek file + `manifest.json`). Har device par ek jaisi, insaani awaz aati hai. Jis jumle ki file nahi hoti (jo aap ne admin mein badla) wo browser ki awaz se chalta hai.

**Admin se text badalne ke baad nayi awaz banana (3 step):**
1. Admin → *Voice agent* → **Export voice texts** (file `voice-texts.json` download hogi; panel mein dikhta hai kitne jumlon ki audio baqi hai).
2. Apne computer par (ek baar setup): `pip install kokoro-onnx soundfile numpy` aur ffmpeg install karein. Do model files `tools/` mein rakhein:
   `kokoro-v1.0.int8.onnx` aur `voices-v1.0.bin` — https://github.com/thewh1teagle/kokoro-onnx/releases/tag/model-files-v1.0
3. `python tools/make_voice.py voice-texts.json` chalayein (sirf naye jumle bante hain), phir `voice/` folder site ke saath upload kar dein.

Awaz badalni ho to: `VOICE_EN=af_bella VOICE_UR=hf_beta python tools/make_voice.py ...` (English ke liye af_heart, af_bella, af_nicole, am_adam…; Urdu ke liye hf_alpha, hf_beta, hm_omega…). Urdu clips Kokoro ki Hindi voices se bante hain (Urdu aur Hindi bolchaal mein ek jaisi hain) — pehle sun kar tasalli kar lein.
Bilkul apni awaz chahiye to har jawab ke saath **● Record** / MP3 upload (woh sab se pehle chalti hai).

## Appointment booking (chat box) — bina AI / API key ke

Visitor demo chat mein "Book an appointment" dabaye (ya likhe) to assistant khud poochta hai: naam → phone/WhatsApp → email → topic → din → waqt → confirm. Free slots server se check hote hain, **double booking nahi ho sakti**.

* **Settings:** Admin → *Booking settings* (kaam ke din, opening/closing time, slot ki length, holidays, topics, auto-confirm).
* **Appointments:** Admin → *Appointments* mein sab bookings, Confirm / Cancel / Done, aur "WhatsApp customer" (customer ke number par tayyar message khulta hai).
* **Customer ko confirmation:**
  * **Email — khud ba khud**, jab Admin → Settings mein SMTP set ho. Confirm / cancel par customer ko email jati hai, owner ko har nayi booking par.
  * **WhatsApp:** customer ko chat mein "WhatsApp" button milta hai (booking ki details aap ke number par bhejta hai) aur admin se ek click par customer ko confirmation message khul jata hai. *Bina kisi click ke* khud WhatsApp message bhejna sirf Meta ke WhatsApp Business Cloud API se mumkin hai (token chahiye) — yeh abhi shamil nahi.
  * Customer ke liye "Add to calendar" (.ics) aur "Directions" bhi aate hain.
* Static mode (server ke bagair) mein booking request WhatsApp / email button se aap tak pohanchti hai (slot lock nahi hota).

## Google Map

Admin → *Contact, WhatsApp & Map* mein address likhein — map khud lag jata hai (**API key nahi chahiye**). Exact pin ke liye Google Maps → Share → *Embed a map* ka code paste kar dein. "Dark map style" aur "Office map" section on/off bhi wahin se.

## Awaz ko aur natural banana

1. Edge / Chrome mein "Test voice" dabayein; neeche "Voice: …" mein dikhta hai kaun si awaz use ho rahi hai. "Natural" / "Online" wali awaz chunein.
2. Sab se behtar: Admin → Voice agent → har jawab ke saath **● Record** se apni (ya kisi professional ki) awaz record karein, ya MP3 upload karein. Woh robot awaz ki jagah chalti hai (aur na chale to automatically browser voice par fallback hota hai).

## Dubai Expo form, Startup section aur Leads (Excel)

- **Expo form** site ke bilkul upar (hero ke foran baad) hai. Text, event ka naam, dates, venue aur bullets admin → **Dubai Expo form** se badalte hain. Hide karne ke liye Show / hide.
- **Startup services** section aur **SaaS / Agentic as a Service (GaaS)** service cards admin mein editable hain.
- **Leads & Expo (Excel)** tab: search, filter (Expo / Website / Status), **Download Excel (.xlsx)** aur CSV. Node server par har lead ka status (New, Contacted, In discussion, Won, Not interested) bhi set hota hai.
- **Node server mode**: form ka data seedha server mein save hota hai aur admin mein foran nazar aata hai (email bhi aati hai agar SMTP set ho).
- **GitHub Pages (static) mode**: wahan server nahi hota, is liye visitors ka data jama karne ke liye free **Google Sheet** connector hai: Leads tab → "Google Sheet connect karein" mein 5 steps likhe hain (Apps Script code copy button ke saath). Sheet ka data admin mein **Load from Sheet** se aata hai, aur wahi sheet Excel mein bhi download ho sakti hai. Form ka email (FormSubmit) bhi saath chalta hai.
- Expo ke din booth par tablet se form bharwane ke liye server mode behtar hai (ek IP se 40 submissions / 10 minute allowed).

## Go Live tab (sab se pehle yahi)

Admin mein pehla tab **Go Live** hai, 3 step:
1. **Publish**: GitHub token ek baar paste karein. Uske baad har **Save & Publish** seedha live ho jata hai (1–2 minute), dobara file upload nahi karni.
2. **Email**: static site par sirf email likhein, **Test email** dabayein (pehli dafa FormSubmit ka activation email aata hai, usay confirm karein). Node server par email + password Settings tab mein.
3. **Domain**: domain likhein, DNS records copy karein (Namecheap mein lagayein), **Domain attach karo** (CNAME commit hota hai), phir **DNS check**. Akhir mein GitHub → Settings → Pages mein Enforce HTTPS.

## Links tab (on/off)

Tamam external links (products, services, LinkedIn, Instagram, Facebook, WhatsApp, map) ek tab mein hain, har aik ka on/off. Default mein sab OFF hain (KladAI ka product link bhi), jab tak aap khud on na karein, koi link nahi chalta.

## GitHub Pages par live changes (bina server ke)

GitHub Pages sirf static files chalata hai, isliye wahan admin "Save" sirf usi browser mein hota hai. Customers ko changes dikhane ke liye:

1. Is `index.html` ko repo mein upload karein (purani file replace).
2. GitHub → Settings → Developer settings → Personal access tokens → **Fine-grained tokens** → Generate. Repository access: *Only select repositories* (sirf site ka repo). Permissions: **Contents → Read and write**.
3. Site par `#admin` kholein → login (default `admin123`, badal lein) → **Settings → Publish live** mein owner, repo, branch aur token daalein → *Save GitHub settings* → *Test connection*.
4. Ab har **Save & Publish** changes (aur upload ki hui images) `site-config.json` / `uploads/` mein commit kar deta hai. 1–2 minute mein sab ko nazar aate hain.

Jo changes pehle kisi browser mein save hui thin: usi browser mein admin kholein, token set karein, **Publish now** dabayein.
Limits: token sirf us browser mein rehta hai; admin password client-side hai (static site mein asli security nahi); booking slot-lock, leads aur khud-email ke liye Node server chahiye.

## Hosting (zaroori)

Server ko aisi jagah chalayein jahan **file disk save rahe**: VPS (DigitalOcean/Hetzner/Contabo) + `pm2`, Render/Railway/Fly (persistent disk/volume ke saath), ya cPanel "Setup Node.js App".
Vercel/Netlify jaisi serverless hosting par yeh save nahi hogi. Data folder alag rakhna ho: `DATA_DIR=/var/pakai-data node server.js`.

```bash
npm i -g pm2 && ADMIN_PASSWORD='...' pm2 start server.js --name pakai && pm2 save
```

HTTPS lagayein (Nginx/Caddy/Cloudflare) — mic (voice input) sirf HTTPS par chalta hai.

## Files

* `server.js` — server (auth, save, upload, leads, built-in SMTP email)
* `public/index.html` — poori website + admin panel
* `public/voice/` — studio voice ki MP3 files + manifest (site ke saath upload hone chahiye)
* `tools/make_voice.py` — voice clips banane wali script (model files `tools/` mein alag se rakhni hain)
* `data/` — site.json, uploads/, leads.json, appointments.json, backups/ (har save se pehle auto-backup, aakhri 30), secrets.json (**kisi ko share na karein**)

## Security notes

Password scrypt se hashed hai, login rate-limited hai, session cookie HttpOnly + SameSite=Strict hai, uploads sirf asli images/audio (file signature se check) allowed hain, aur form mein spam-honeypot hai.
