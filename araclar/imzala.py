#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NormPanel sürüm imzalayıcı (GitHub Actions içinde çalışır).

Bir sürümdeki NormPanel.exe için doğru manifest.json üretir, gizli
anahtarla (NP_GUNCELLEME_ANAHTAR secret'ı) Ed25519 imzalar, açık anahtarla
doğrular ve yükler. .npupd varsa içindeki manifest.json'ı da düzeltir.

Gizli anahtar yalnızca ortam değişkeninden okunur; asla yazdırılmaz.
Her şey zaten doğruysa hiçbir şey yüklemez (döngüye girmez).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import load_pem_private_key

REPO = os.environ.get("GITHUB_REPOSITORY", "hasanbenzer/normpanel-guncelleme")
ACIK_ANAHTAR_HEX = "709BC8CBE3A5F53DA2160B790F44FBE7072E902272F4B1D701F3C02F86AB8972"
TABAN = f"https://github.com/{REPO}/releases/latest/download/"
EXE_URL = TABAN + "NormPanel.exe"


def hata(msg: str) -> None:
    print(f"::error::{msg}")
    sys.exit(1)


def gh(*args: str, capture: bool = True) -> str:
    r = subprocess.run(["gh", *args], capture_output=capture, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:3])} başarısız: {(r.stderr or '').strip()}")
    return r.stdout if capture else ""


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_dosya(p: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
            n += len(c)
    return h.hexdigest(), n


def yuk(surum, sha, boyut, url) -> bytes:
    return f"{str(surum).strip()}\n{str(sha).strip().lower()}\n{int(boyut)}\n{(url or '').strip()}".encode("utf-8")


ACIK = Ed25519PublicKey.from_public_bytes(bytes.fromhex(ACIK_ANAHTAR_HEX))


def dogrula(surum, sha, boyut, url, imza_hex) -> bool:
    try:
        ACIK.verify(bytes.fromhex((imza_hex or "").strip()), yuk(surum, sha, boyut, url))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def manifest_gecerli_mi(m: dict | None, surum, sha, boyut) -> bool:
    if not isinstance(m, dict):
        return False
    try:
        return (
            str(m.get("surum", "")).strip() == surum
            and str(m.get("sha256", "")).strip().lower() == sha
            and int(m.get("boyut", -1)) == boyut
            and str(m.get("url", "")).strip() == EXE_URL
            and str(m.get("dosya", "")) == "NormPanel.exe"
            and dogrula(surum, sha, boyut, EXE_URL, m.get("imza", ""))
        )
    except (TypeError, ValueError):
        return False


def varliklari_al(tag: str) -> list[dict]:
    d = json.loads(gh("release", "view", tag, "-R", REPO, "--json", "assets"))
    return d.get("assets") or []


def varliklari_bekle(tag: str) -> list[dict]:
    """Sürüm yayınlanırken dosyalar hâlâ yükleniyor olabilir: NormPanel.exe
    görünene ve dosya listesi ~45 sn değişmeyene kadar bekle (en çok ~8 dk)."""
    son_imza = None
    sabit_baslangic = time.time()
    bitis = time.time() + 480
    while True:
        assets = varliklari_al(tag)
        imza = sorted((a["name"], a.get("size"), a.get("state", "uploaded")) for a in assets)
        exe_var = any(a["name"] == "NormPanel.exe" for a in assets)
        if imza != son_imza:
            son_imza = imza
            sabit_baslangic = time.time()
        elif exe_var and time.time() - sabit_baslangic >= 45:
            return assets
        if time.time() > bitis:
            if exe_var:
                return assets
            hata(
                f"'{tag}' sürümünde NormPanel.exe bulunamadı. Lütfen sürüme "
                "tam olarak 'NormPanel.exe' adıyla program dosyasını yükleyin, sonra "
                "Actions → 'Sürümü imzala' → 'Run workflow' ile bu etiketi yeniden çalıştırın."
            )
        time.sleep(10)


def indir(tag: str, ad: str, klasor: Path) -> Path:
    gh("release", "download", tag, "-R", REPO, "-p", ad, "-D", str(klasor), "--clobber")
    p = klasor / ad
    if not p.is_file():
        raise RuntimeError(f"{ad} indirilemedi")
    return p


def npupd_oku(p: Path) -> tuple[dict | None, str | None, str | None, int | None]:
    """(iç manifest, VERSION, iç exe sha, iç exe boyut)"""
    man = ver = None
    esha = None
    eboy = None
    with zipfile.ZipFile(p) as z:
        for info in z.infolist():
            ad = info.filename.replace("\\", "/")
            if ad == "manifest.json":
                try:
                    man = json.loads(z.read(info).decode("utf-8-sig"))
                except Exception:
                    man = None
            elif ad == "VERSION":
                ver = z.read(info).decode("utf-8-sig", "replace").strip().split()[0] if z.read(info).strip() else None
            elif ad == "NormPanel.exe":
                h = hashlib.sha256()
                n = 0
                with z.open(info) as f:
                    for c in iter(lambda: f.read(1 << 20), b""):
                        h.update(c)
                        n += len(c)
                esha, eboy = h.hexdigest(), n
    return man, ver, esha, eboy


def npupd_yeniden_yaz(kaynak: Path, hedef: Path, ic_man: dict, exe: Path, exe_degistir: bool) -> None:
    ic_json = json.dumps(ic_man, ensure_ascii=False, indent=2)
    with zipfile.ZipFile(kaynak) as zi, zipfile.ZipFile(hedef, "w", compression=zipfile.ZIP_DEFLATED) as zo:
        man_yazildi = False
        exe_yazildi = False
        for info in zi.infolist():
            ad = info.filename.replace("\\", "/")
            if ad == "manifest.json":
                zo.writestr(info, ic_json, compress_type=zipfile.ZIP_DEFLATED)
                man_yazildi = True
            elif ad == "NormPanel.exe" and exe_degistir:
                zo.write(exe, arcname=info.filename)
                exe_yazildi = True
            else:
                with zi.open(info) as src, zo.open(info, "w") as dst:
                    for c in iter(lambda: src.read(1 << 20), b""):
                        dst.write(c)
                if ad == "NormPanel.exe":
                    exe_yazildi = True
        if not man_yazildi:
            zo.writestr("manifest.json", ic_json)
        if not exe_yazildi:
            zo.write(exe, arcname="NormPanel.exe")


def main() -> None:
    tag = (os.environ.get("NP_TAG") or "").strip()
    if not tag:
        hata("Sürüm etiketi (tag) verilmedi.")
    print(f"Sürüm etiketi: {tag}")

    assets = varliklari_bekle(tag)
    adlar = [a["name"] for a in assets]
    print("Sürümdeki dosyalar:", ", ".join(adlar) or "(yok)")
    if "NormPanel.exe" not in adlar:
        hata(f"'{tag}' sürümünde NormPanel.exe yok. Güncelleme için program dosyası şart.")
    npupd_adlari = sorted(a for a in adlar if a.lower().endswith(".npupd"))
    if len(npupd_adlari) > 1:
        hata("Sürümde birden fazla .npupd var; lütfen yalnızca birini bırakın: " + ", ".join(npupd_adlari))
    npupd_ad = npupd_adlari[0] if npupd_adlari else None

    tmp = Path(tempfile.mkdtemp(prefix="npimza_"))
    exe = indir(tag, "NormPanel.exe", tmp)
    sha, boyut = sha256_dosya(exe)
    print(f"NormPanel.exe: {boyut} bayt, sha256 {sha}")

    eski: dict | None = None
    if "manifest.json" in adlar:
        try:
            eski = json.loads(indir(tag, "manifest.json", tmp).read_text(encoding="utf-8-sig"))
        except Exception as e:  # bozuk manifest: baştan üret
            print(f"Uyarı: mevcut manifest.json okunamadı ({e}); yeniden üretilecek.")
            eski = None

    npupd = ic_man = ver = None
    ic_esha = ic_eboy = None
    if npupd_ad:
        npupd = indir(tag, npupd_ad, tmp)
        try:
            ic_man, ver, ic_esha, ic_eboy = npupd_oku(npupd)
        except zipfile.BadZipFile:
            hata(f"{npupd_ad} geçerli bir paket (zip) değil.")

    # Sürüm numarası: etiket (v öneki atılır) > npupd VERSION > mevcut manifest > sürüm başlığı
    surum = ""
    t = tag[1:] if tag[:1] in ("v", "V") else tag
    if re.fullmatch(r"\d+(\.\d+)*", t):
        surum = t
    elif ver:
        surum = ver
    elif eski and str(eski.get("surum", "")).strip():
        surum = str(eski["surum"]).strip()
    if not surum:  # son çare: sürüm başlığı, örn. "NormPanel 6.5.9"
        try:
            baslik = json.loads(gh("release", "view", tag, "-R", REPO, "--json", "name")).get("name") or ""
            mm = re.search(r"\d+(?:\.\d+)+", baslik)
            surum = mm.group(0) if mm else ""
        except Exception:
            surum = ""
    if not surum:
        hata("Sürüm numarası bulunamadı. Etiketi 'v6.5.9' gibi verin.")
    print(f"Sürüm: {surum}")

    # Notlar: mevcut manifest > sürüm açıklaması
    notlar = ""
    if eski and str(eski.get("notlar") or "").strip():
        notlar = str(eski["notlar"]).strip()
    else:
        try:
            notlar = (json.loads(gh("release", "view", tag, "-R", REPO, "--json", "body")).get("body") or "").strip()
        except Exception:
            notlar = ""

    # ---- Zaten doğru mu? (döngü koruması) ----
    dis_ok = manifest_gecerli_mi(eski, surum, sha, boyut)
    paket_ok = True
    if npupd:
        psha, pboy = sha256_dosya(npupd)
        paket_ok = (
            manifest_gecerli_mi(ic_man, surum, sha, boyut)
            and ic_esha == sha and ic_eboy == boyut
            and eski is not None
            and str(eski.get("paket_url", "")) == TABAN + npupd_ad
            and str(eski.get("paket_sha256", "")).lower() == psha
            and int(eski.get("paket_boyut", -1) or -1) == pboy
        )
    elif eski and (eski.get("paket_url") or eski.get("paket_sha256")):
        paket_ok = False  # olmayan pakete işaret ediyor
    if dis_ok and paket_ok:
        print("Her şey zaten doğru imzalı. Hiçbir şey değiştirilmedi.")
        _ozet(f"✅ `{tag}` zaten doğru imzalı, değişiklik yapılmadı.")
        return

    # ---- İmzala ----
    pem = os.environ.get("NP_GUNCELLEME_ANAHTAR") or ""
    if not pem.strip():
        hata("NP_GUNCELLEME_ANAHTAR gizli anahtarı tanımlı değil.")
    try:
        key = load_pem_private_key(pem.encode("utf-8"), password=None)
    except Exception:
        hata("Gizli anahtar okunamadı (biçim hatalı).")
    del pem
    if not isinstance(key, Ed25519PrivateKey):
        hata("Gizli anahtar Ed25519 değil.")
    imza = key.sign(yuk(surum, sha, boyut, EXE_URL)).hex().upper()
    if not dogrula(surum, sha, boyut, EXE_URL, imza):
        hata("Gizli anahtar, programdaki açık anahtarla eşleşmiyor. İmza yüklenmedi.")

    temel = {
        "surum": surum,
        "notlar": notlar,
        "url": EXE_URL,
        "sha256": sha,
        "boyut": boyut,
        "dosya": "NormPanel.exe",
        "imza": imza,
    }
    yuklenecek: list[Path] = []
    man = dict(temel)

    if npupd:
        yeni_npupd = tmp / "yeni" / npupd_ad
        yeni_npupd.parent.mkdir(parents=True, exist_ok=True)
        exe_degistir = not (ic_esha == sha and ic_eboy == boyut)
        if exe_degistir:
            print("Uyarı: .npupd içindeki NormPanel.exe sürümdekinden farklı; sürümdeki exe ile değiştiriliyor.")
        npupd_yeniden_yaz(npupd, yeni_npupd, dict(temel), exe, exe_degistir)
        # kontrol
        m2, _, s2, b2 = npupd_oku(yeni_npupd)
        if not (manifest_gecerli_mi(m2, surum, sha, boyut) and s2 == sha and b2 == boyut):
            hata("Yeniden yazılan .npupd doğrulanamadı.")
        psha, pboy = sha256_dosya(yeni_npupd)
        man["paket_url"] = TABAN + npupd_ad
        man["paket_sha256"] = psha
        man["paket_boyut"] = pboy
        yuklenecek.append(yeni_npupd)

    if not manifest_gecerli_mi(man, surum, sha, boyut):
        hata("Üretilen manifest doğrulanamadı.")
    man_p = tmp / "yeni" / "manifest.json"
    man_p.parent.mkdir(parents=True, exist_ok=True)
    man_p.write_text(json.dumps(man, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    yuklenecek.insert(0, man_p)

    gh("release", "upload", tag, "-R", REPO, "--clobber", *[str(p) for p in yuklenecek])
    print("Yüklendi:", ", ".join(p.name for p in yuklenecek))

    # Yükleneni geri indirip doğrula
    kontrol = tmp / "kontrol"
    kontrol.mkdir()
    m3 = json.loads(indir(tag, "manifest.json", kontrol).read_text(encoding="utf-8"))
    if not manifest_gecerli_mi(m3, surum, sha, boyut):
        hata("Yüklenen manifest.json geri okunduğunda doğrulanamadı.")
    print("Yüklenen manifest.json doğrulandı.")
    _ozet(f"✅ `{tag}` imzalandı: sürüm {surum}, " + ", ".join(p.name for p in yuklenecek) + " yüklendi.")


def _ozet(metin: str) -> None:
    p = os.environ.get("GITHUB_STEP_SUMMARY")
    if p:
        with open(p, "a", encoding="utf-8") as f:
            f.write(metin + "\n")


if __name__ == "__main__":
    main()
