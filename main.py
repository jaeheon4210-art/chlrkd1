import io
import json
import os
import zipfile
import altair as alt
import pandas as pd
import streamlit as st
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier

alt.data_transformers.disable_max_rows()

# 1. 페이지 기본 설정
st.set_page_config(
    page_title="사이버보안 URL 데이터 분석 대시보드",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ---------------------------------------------------------
# 2. 데이터 로드 함수 (CSV / JSON / ZIP 및 내장 샘플 지원)
# ---------------------------------------------------------
def read_bytes_to_df(filename, raw_bytes):
    fname = filename.lower()
    if fname.endswith(".csv"):
        for enc in ["utf-8", "utf-8-sig", "cp949", "euc-kr"]:
            try:
                return pd.read_csv(io.BytesIO(raw_bytes), encoding=enc)
            except Exception:
                continue
    elif fname.endswith(".json"):
        for enc in ["utf-8", "utf-8-sig", "cp949"]:
            try:
                parsed = json.loads(raw_bytes.decode(enc))
                if isinstance(parsed, list):
                    return pd.json_normalize(parsed)
                for v in parsed.values():
                    if isinstance(v, list) and len(v) > 0:
                        return pd.json_normalize(v)
                return pd.json_normalize(parsed)
            except Exception:
                continue
    elif fname.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for inner in zf.namelist():
                if inner.lower().endswith((".csv", ".json")) and not inner.startswith("__MACOSX"):
                    df = read_bytes_to_df(inner, zf.read(inner))
                    if df is not None and not df.empty:
                        return df
    return None

def find_repo_data_file():
    ignore_dirs = {".git", "__pycache__", "venv", ".venv", ".streamlit"}
    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        for f in files:
            if f.lower().endswith((".csv", ".json", ".zip")) and f.lower() not in ["package.json", "tsconfig.json"]:
                full_path = os.path.join(root, f)
                with open(full_path, "rb") as fp:
                    df = read_bytes_to_df(f, fp.read())
                if df is not None and not df.empty:
                    return df, full_path
    return None, None

def get_builtin_sample():
    records = [
        {"url": "https://www.kisa.or.kr", "label": "benign"},
        {"url": "https://www.data.go.kr", "label": "benign"},
        {"url": "https://www.naver.com", "label": "benign"},
        {"url": "https://www.kakao.com", "label": "benign"},
        {"url": "https://www.samsung.com", "label": "benign"},
        {"url": "https://www.skhynix.com", "label": "benign"},
        {"url": "https://www.gov.kr", "label": "benign"},
        {"url": "https://www.google.com", "label": "benign"},
        {"url": "https://github.com", "label": "benign"},
        {"url": "https://www.moe.go.kr", "label": "benign"},
        {"url": "https://www.scienceall.com", "label": "benign"},
        {"url": "https://www.kisti.re.kr", "label": "benign"},
        {"url": "https://www.etri.re.kr", "label": "benign"},
        {"url": "https://www.kaist.ac.kr", "label": "benign"},
        {"url": "https://www.snu.ac.kr", "label": "benign"},
        {"url": "https://www.boho.or.kr", "label": "benign"},
        {"url": "https://www.krcert.or.kr", "label": "benign"},
        {"url": "https://www.nts.go.kr", "label": "benign"},
        {"url": "https://www.police.go.kr", "label": "benign"},
        {"url": "https://www.fss.or.kr", "label": "benign"},
        {"url": "https://www.bok.or.kr", "label": "benign"},
        {"url": "https://www.coursera.org", "label": "benign"},
        {"url": "https://docs.python.org", "label": "benign"},
        {"url": "https://pandas.pydata.org", "label": "benign"},
        {"url": "https://www.wikipedia.org", "label": "benign"},
        {"url": "https://www.coupang.com", "label": "benign"},
        {"url": "https://www.kyobobook.co.kr", "label": "benign"},
        {"url": "https://www.weather.go.kr", "label": "benign"},
        {"url": "https://www.korail.com", "label": "benign"},
        {"url": "https://www.ebs.co.kr", "label": "benign"},
        {"url": "http://kisa-security-verify-login.com/auth/update.php?id=99281", "label": "malicious"},
        {"url": "http://naver-account-check-2026.xyz/login/confirm?user=test", "label": "malicious"},
        {"url": "http://gov-kr-tax-refund-notice.info/apply/index.html?token=8812", "label": "malicious"},
        {"url": "http://192.168.104.22/malware/payload_dropper.exe", "label": "malicious"},
        {"url": "http://parcel-delivery-tracking-kr.top/sms/view.php?code=7741", "label": "malicious"},
        {"url": "http://kakao-cert-renewal-alert.club/verify/step1?session=ab12cd", "label": "malicious"},
        {"url": "http://bank-security-card-update.site/kr/login.jsp?err=1", "label": "malicious"},
        {"url": "http://free-gift-event-claim-now.online/win/prize?ref=sms01", "label": "malicious"},
        {"url": "http://microsoft-onedrive-doc-share.vip/view/invoice_2026.pdf.exe", "label": "malicious"},
        {"url": "http://police-summons-notice-check.net/case/detail.php?no=40291", "label": "malicious"},
        {"url": "http://samsung-pay-reward-point.shop/claim/auth?uid=5510", "label": "malicious"},
        {"url": "http://apple-id-locked-unlock-now.icu/signin/verify?lang=ko", "label": "malicious"},
        {"url": "http://health-insurance-refund-2026.buzz/nhis/check.php?p=1", "label": "malicious"},
        {"url": "http://203.0.113.88:8080/botnet/gate.php?cmd=init", "label": "malicious"},
        {"url": "http://urgent-account-suspension-warning.work/portal/reset?id=33", "label": "malicious"},
        {"url": "http://cj-logistics-address-error.click/re-delivery/form.html", "label": "malicious"},
        {"url": "http://google-drive-shared-file-viewer.link/download/setup.scr", "label": "malicious"},
        {"url": "http://nts-hometax-overdue-notice.monster/tax/pay.php?code=910", "label": "malicious"},
        {"url": "http://mobile-carrier-point-expire.today/kt-skt/redeem?m=1", "label": "malicious"},
        {"url": "http://crypto-wallet-airdrop-bonus.pro/connect/metamask?v=2", "label": "malicious"},
        {"url": "http://fss-financial-supervisory-alert.xyz/safe/install_app.apk", "label": "malicious"},
        {"url": "http://coupang-order-cancel-refund.top/cs/verify.php?ord=77821", "label": "malicious"},
        {"url": "http://instagram-copyright-violation-appeal.info/help/confirm", "label": "malicious"},
        {"url": "http://zoom-meeting-client-update-required.site/bin/ZoomInstaller.exe", "label": "malicious"},
        {"url": "http://198.51.100.45/c2/beacon.php?host=win10-pc", "label": "malicious"},
        {"url": "http://netflix-payment-declined-update.club/billing/card?retry=true", "label": "malicious"},
        {"url": "http://kr-post-office-customs-fee.online/pay/tracking?id=KR99201", "label": "malicious"},
        {"url": "http://discord-nitro-free-3months-gift.shop/claim/login", "label": "malicious"},
        {"url": "http://bank-otp-reissue-center.vip/security/otp.php?step=2", "label": "malicious"},
        {"url": "http://university-scholarship-apply-2026.work/student/login.php", "label": "malicious"},
        {"url": None, "label": "malicious"},
        {"url": "https://www.naver.com", "label": "benign"},
        {"url": "   ", "label": "benign"},
        {"url": "invalid_url_no_dot", "label": "malicious"},
        {"url": "abc", "label": None},
    ]
    return pd.DataFrame(records)

def extract_features(url_series):
    # 끝 슬래시(/) 정규화: https://www.naver.com/ 와 https://www.naver.com 이 동일하게 판별되도록 처리
    s = url_series.astype(str).str.strip().str.lower().str.rstrip("/")
    feats = pd.DataFrame()
    feats["url_length"] = s.str.len()
    feats["dot_count"] = s.str.count(r"\.")
    feats["hyphen_count"] = s.str.count("-")
    feats["slash_count"] = s.str.count("/")
    feats["query_count"] = s.str.count(r"\?")
    feats["equal_count"] = s.str.count("=")
    feats["digit_count"] = s.str.count(r"\d")
    feats["is_https_num"] = s.str.startswith("https://").astype(int)
    feats["has_ip"] = s.str.contains(r"https?://\d+\.\d+\.\d+\.\d+", regex=True).astype(int)
    feats["has_www"] = s.str.contains(r"https?://www\.", regex=True).astype(int)
    feats["suspicious_kw"] = s.str.contains(
        r"login|verify|secure|account|update|confirm|bank|auth|free|gift|claim|signin|password|pay|refund|weebly|firebaseapp|web\.app|xsph|gq|tk|ml|xyz|top|club|icu|buzz|work|click|monster|vip",
        regex=True
    ).astype(int)
    return feats

# ---------------------------------------------------------
# 3. 사이드바 (파일 업로드 및 색상 테마 설정)
# ---------------------------------------------------------
with st.sidebar:
    st.header("🎨 화면 및 데이터 설정")
    theme_choice = st.selectbox(
