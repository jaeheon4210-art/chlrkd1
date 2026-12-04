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

st.set_page_config(
    page_title="사이버보안 URL 데이터 분석 대시보드",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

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

with st.sidebar:
    st.header("🎨 화면 및 데이터 설정")
    theme_options = ["사이버 블루 & 레드", "에메랄드 틸 & 오렌지", "딥 인디고 & 코랄"]
    theme_choice = st.selectbox("그래프 색상 테마", theme_options)
    palette_map = {
        "사이버 블루 & 레드": ["#1E88E5", "#E53935"],
        "에메랄드 틸 & 오렌지": ["#00897B", "#F4511E"],
        "딥 인디고 & 코랄": ["#3949AB", "#D81B60"]
    }
    normal_color, mal_color = palette_map[theme_choice]
    st.divider()
    uploaded = st.file_uploader("데이터 파일 변경 (CSV / JSON / ZIP)", type=["csv", "json", "zip"])

if uploaded is not None:
    df_raw = read_bytes_to_df(uploaded.name, uploaded.read())
    source_label = uploaded.name
else:
    df_raw, repo_path = find_repo_data_file()
    source_label = os.path.basename(repo_path) if df_raw is not None else "KISA 사이버보안 AI데이터셋 샘플"

if df_raw is None or df_raw.empty:
    df_raw = get_builtin_sample()
    source_label = "KISA 사이버보안 AI데이터셋 샘플"

cols = list(df_raw.columns)
url_col = next((c for c in cols if c.lower() in ["url", "uri", "domain", "홈페이지주소"]), cols[0])
label_col = next((c for c in cols if c.lower() in ["label", "status", "type", "class"]), cols[min(1, len(cols) - 1)])
is_phiusiil = ("URLSimilarityIndex" in df_raw.columns) or ("FILENAME" in df_raw.columns)

df = df_raw[[url_col, label_col]].copy()
df.columns = ["url", "raw_label"]
before_rows = len(df)

df = df.dropna(subset=["url", "raw_label"])
df["url"] = df["url"].astype(str).str.strip()
df = df[(df["url"] != "") & (df["url"].str.lower() != "nan") & (df["url"].str.lower() != "none")]
after_na_rows = len(df)

df["url"] = df["url"].str.lower()
df = df.drop_duplicates(subset=["url"])
df = df[df["url"].str.contains(r"\.", regex=True) & (df["url"].str.len() >= 5)]
after_rows = len(df)

def map_label(val):
    s = str(val).strip().lower()
    if s in ["1", "1.0"]:
        return "정상 URL" if is_phiusiil else "악성 URL"
    if s in ["0", "0.0"]:
        return "악성 URL" if is_phiusiil else "정상 URL"
    if s in ["benign", "legitimate", "normal", "정상", "safe"]:
        return "정상 URL"
    return "악성 URL"

df["구분"] = df["raw_label"].apply(map_label)
df["target"] = (df["구분"] == "악성 URL").astype(int)

feat_df = extract_features(df["url"])
df = pd.concat([df.reset_index(drop=True), feat_df.reset_index(drop=True)], axis=1)
df["special_total"] = df["dot_count"] + df["hyphen_count"] + df["slash_count"] + df["query_count"] + df["equal_count"]
df["is_https"] = df["is_https_num"].map({1: "HTTPS 사용", 0: "HTTP / 기타"})

def classify_ai_trap(row):
    if row["구분"] == "악성 URL":
        if row["is_https"] == "HTTPS 사용" and row["url_length"] <= 40:
            return "위장형 악성 (짧고 HTTPS 사용 → AI가 정상으로 오판 위험)"
        return "일반 악성 (길거나 HTTP 사용)"
    else:
        if row["url_length"] >= 50 or row["special_total"] >= 8:
            return "복잡한 정상 (길고 특수문자 많음 → AI가 악성으로 오판 위험)"
        return "일반 정상 (짧고 단순함)"

df["AI_판별_유형"] = df.apply(classify_ai_trap, axis=1)

@st.cache_data(show_spinner="분류 모델을 학습하고 성능을 평가하는 중입니다...")
def train_and_evaluate_models(data_df):
    feature_cols = [
        "url_length", "dot_count", "hyphen_count", "slash_count",
        "query_count", "equal_count", "digit_count", "is_https_num",
        "has_ip", "has_www", "suspicious_kw"
    ]
    X = data_df[feature_cols]
    y = data_df["target"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    ai_heuristic_pred = ((X_test["is_https_num"] == 0) | (X_test["url_length"] > 45) | (X_test["has_ip"] == 1)).astype(int)

    models = {
        "기준선 1: 다수 범주 찍기 (Dummy)": DummyClassifier(strategy="most_frequent"),
        "후보 1: 로지스틱 회귀 (Logistic Regression)": LogisticRegression(max_iter=500, random_state=42),
        "후보 2: 의사결정나무 (Decision Tree)": DecisionTreeClassifier(max_depth=8, random_state=42),
        "후보 3: 랜덤 포레스트 (Random Forest)": RandomForestClassifier(n_estimators=60, max_depth=12, random_state=42, n_jobs=-1)
    }

    results = []
    trained_rf = None

    results.append({
        "모델 구분": "기준선 2: 범용 생성형 AI 겉모습 추론 (HTTPS·길이 직관)",
        "정확도 (Accuracy)": round(accuracy_score(y_test, ai_heuristic_pred) * 100, 2),
        "정밀도 (Precision)": round(precision_score(y_test, ai_heuristic_pred, zero_division=0) * 100, 2),
        "재현율 (Recall)": round(recall_score(y_test, ai_heuristic_pred, zero_division=0) * 100, 2),
        "F1 점수": round(f1_score(y_test, ai_heuristic_pred, zero_division=0), 3)
    })

    for name, clf in models.items():
        clf.fit(X_train, y_train)
        preds = clf.predict(X_test)
        results.append({
            "모델 구분": name,
            "정확도 (Accuracy)": round(accuracy_score(y_test, preds) * 100, 2),
            "정밀도 (Precision)": round(precision_score(y_test, preds, zero_division=0) * 100, 2),
            "재현율 (Recall)": round(recall_score(y_test, preds, zero_division=0) * 100, 2),
            "F1 점수": round(f1_score(y_test, preds, zero_division=0), 3)
        })
        if "랜덤 포레스트" in name:
            trained_rf = clf

    return len(X_train), len(X_test), pd.DataFrame(results), trained_rf, feature_cols

train_cnt, test_cnt, eval_df, rf_model, feature_cols = train_and_evaluate_models(df)

st.title("🛡️ 범용 생성형 AI는 정말 악성 URL과 정상 URL을 구별할 수 있을까?")
st.caption(f"분석 데이터: **{source_label}** | 머신러닝 분류 모델 학습·평가 및 생성형 AI 판별 한계 검증")

normal_df = df[df["구분"] == "정상 URL"]
mal_df = df[df["구분"] == "악성 URL"]
normal_avg_len = normal_df["url_length"].mean() if len(normal_df) > 0 else 0
mal_avg_len = mal_df["url_length"].mean() if len(mal_df) > 0 else 0

k1, k2, k3, k4 = st.columns(4)
k1.metric("정제 완료 데이터", f"{after_rows:,} 건", f"훈련 {train_cnt:,} / 테스트 {test_cnt:,}")
k2.metric("정상 : 악성 건수", f"{len(normal_df):,} : {len(mal_df):,}")
k3.metric("정상 URL 평균 길이", f"{normal_avg_len:.1f} 자")
k4.metric("악성 URL 평균 길이", f"{mal_avg_len:.1f} 자", f"{(mal_avg_len - normal_avg_len):+.1f} 자")

st.write("")

tab1, tab2, tab3, tab4 = st.tabs([
    "📈 탐색적 데이터 분석 (그래프 7종)",
    "🧹 데이터 전처리 비교",
    "📋 원본 데이터 개요",
    "🤖 모델 학습 및 AI 비교"
])

color_scale = alt.Scale(domain=["정상 URL", "악성 URL"], range=[normal_color, mal_color])

with tab1:
    chart_options = [
        "1. 정상 vs 악성 URL 구성 비율 (도넛 차트)",
        "2. URL 길이 구간별 분포 비교 (나란히 막대그래프)",
        "3. 의심 특수문자 평균 빈도 비교 (가로 막대그래프)",
        "4. HTTPS 보안 프로토콜 사용 비율 (누적 막대그래프)",
        "5. URL 길이와 특수문자 개수의 관계 (통합 산점도)",
        "6. [팀 질문 핵심] 범용 생성형 AI가 오판하기 쉬운 함정 URL 비율",
        "7. [심화 산점도] 유형별 모양·건수 구분 및 기준선 비교"
    ]
    chart_option = st.radio("📌 보고 싶은 그래프를 선택하세요:", chart_options, horizontal=True)
    st.divider()

    if chart_option.startswith("1."):
        count_df = df["구분"].value_counts().reset_index()
        count_df.columns = ["URL 유형", "데이터 개수"]
        count_df["비율"] = (count_df["데이터 개수"] / count_df["데이터 개수"].sum() * 100).round(1)
        chart = alt.Chart(count_df).mark_arc(innerRadius=85, outerRadius=160).encode(
            theta=alt.Theta("데이터 개수:Q", title="데이터 개수 (건)"),
            color=alt.Color("URL 유형:N", scale=color_scale, legend=alt.Legend(title="URL 유형 (정상 vs 악성)")),
            tooltip=["URL 유형", alt.Tooltip("데이터 개수:Q", format=","), alt.Tooltip("비율:Q", format=".1f", title="비율(%)")]
        ).properties(title="정상 URL vs 악성 URL 데이터 구성 비율", height=420)
        st.altair_chart(chart, use_container_width=True)
        n_pct = (len(normal_df) / len(df) * 100) if len(df) > 0 else 0
        m_pct = (len(mal_df) / len(df) * 100) if len(df) > 0 else 0
        st.info(f"💡 **근거 수치 요약**: 전처리 후 총 **{len(df):,}건** 중 정상 URL은 **{len(normal_df):,}건({n_pct:.1f}%)**, 악성 URL은 **{len(mal_df):,}건({m_pct:.1f}%)**입니다.")

    elif chart_option.startswith("2."):
        bins = [0, 20, 40, 60, 80, 10000]
        labels = ["20자 이하", "21~40자", "41~60자", "61~80자", "81자 이상"]
        df["길이_구간"] = pd.cut(df["url_length"], bins=bins, labels=labels).astype(str)
        len_dist = df[df["길이_구간"] != "nan"].groupby(["길이_구간", "구분"]).size().reset_index(name="건수")
        chart = alt.Chart(len_dist).mark_bar().encode(
            x=alt.X("길이_구간:N", sort=labels, title="URL 길이 구간", axis=alt.Axis(labelAngle=0)),
            y=alt.Y("건수:Q", title="URL 개수 (건)"),
            color=alt.Color("구분:N", scale=color_scale, legend=alt.Legend(title="URL 유형 (정상 vs 악성)")),
            xOffset="구분:N",
            tooltip=["길이_구간", "구분", alt.Tooltip("건수:Q", format=",")]
        ).properties(title="URL 길이 구간별 정상 vs 악성 분포 (나란히 비교)", height=420)
        st.altair_chart(chart, use_container_width=True)
        n_med = normal_df["url_length"].median() if len(normal_df) > 0 else 0
        m_med = mal_df["url_length"].median() if len(mal_df) > 0 else 0
        st.info(f"💡 **근거 수치 요약**: 정상 URL 평균은 **{normal_avg_len:.1f}자**(중앙값 {n_med:.0f}자), 악성 URL 평균은 **{mal_avg_len:.1f}자**(중앙값 {m_med:.0f}자)입니다.")

    elif chart_option.startswith("3."):
        special_df = df.groupby("구분")[["dot_count", "hyphen_count", "slash_count", "query_count", "equal_count"]].mean().reset_index()
        special_melted = special_df.melt(id_vars="구분", var_name="특수문자", value_name="평균 횟수")
        special_melted["특수문자"] = special_melted["특수문자"].map({
            "dot_count": "점 ( . )",
            "hyphen_count": "하이픈 ( - )",
            "slash_count": "슬래시 ( / )",
            "query_count": "물음표 ( ? )",
            "equal_count": "등호 ( = )"
        })
        chart = alt.Chart(special_melted).mark_bar().encode(
            y=alt.Y("특수문자:N", title="특수문자 종류", sort="-x"),
            x=alt.X("평균 횟수:Q", title="URL당 평균 등장 횟수 (회)"),
            color=alt.Color("구분:N", scale=color_scale, legend=alt.Legend(title="URL 유형 (정상 vs 악성)")),
            yOffset="구분:N",
            tooltip=["특수문자", "구분", alt.Tooltip("평균 횟수:Q", format=".2f")]
        ).properties(title="정상 vs 악성 URL의 주요 특수문자 평균 등장 횟수 비교", height=420)
        st.altair_chart(chart, use_container_width=True)
        n_hy = normal_df["hyphen_count"].mean() if len(normal_df) > 0 else 0
        m_hy = mal_df["hyphen_count"].mean() if len(mal_df) > 0 else 0
        n_sl = normal_df["slash_count"].mean() if len(normal_df) > 0 else 0
        m_sl = mal_df["slash_count"].mean() if len(mal_df) > 0 else 0
        st.info(f"💡 **근거 수치 요약**: 하이픈(`-`) 평균 개수는 정상 **{n_hy:.2f}회** vs 악성 **{m_hy:.2f}회**, 슬래시(`/`)는 정상 **{n_sl:.2f}회** vs 악성 **{m_sl:.2f}회**입니다.")

    elif chart_option.startswith("4."):
        proto_df = df.groupby(["구분", "is_https"]).size().reset_index(name="건수")
        chart = alt.Chart(proto_df).mark_bar(size=100).encode(
            x=alt.X("구분:N", title="URL 유형 (정상 vs 악성)", axis=alt.Axis(labelAngle=0)),
            y=alt.Y("건수:Q", stack="normalize", title="비율 (0% ~ 100%)", axis=alt.Axis(format="%")),
            color=alt.Color(
                "is_https:N",
                scale=alt.Scale(domain=["HTTPS 사용", "HTTP / 기타"], range=["#2E7D32", "#FFB300"]),
                legend=alt.Legend(title="보안 프로토콜 구분")
            ),
            tooltip=["구분", "is_https", alt.Tooltip("건수:Q", format=",")]
        ).properties(title="정상 vs 악성 URL의 HTTPS 보안 프로토콜 사용 비율", height=420)
        st.altair_chart(chart, use_container_width=True)
        n_https = (normal_df["is_https"] == "HTTPS 사용").mean() * 100 if len(normal_df) > 0 else 0
        m_https = (mal_df["is_https"] == "HTTPS 사용").mean() * 100 if len(mal_df) > 0 else 0
        st.info(f"💡 **근거 수치 요약**: 정상 URL의 HTTPS 비율은 **{n_https:.1f}%**, 악성 URL도 **{m_https:.1f}%**가 HTTPS를 사용합니다.")

    elif chart_option.startswith("5."):
        scatter_df = df.sample(n=min(2000, len(df)), random_state=42)
        max_x = int(scatter_df["url_length"].max()) + 5 if len(scatter_df) > 0 else 100
        max_y = int(scatter_df["special_total"].max()) + 2 if len(scatter_df) > 0 else 20
        chart = alt.Chart(scatter_df).mark_circle(size=55, opacity=0.65).encode(
            x=alt.X("url_length:Q", title="URL 길이 (글자 수)", scale=alt.Scale(domain=[0, max_x])),
            y=alt.Y("special_total:Q", title="특수문자 총 개수 (개)", scale=alt.Scale(domain=[0, max_y])),
            color=alt.Color("구분:N", scale=color_scale, legend=alt.Legend(title="URL 유형 (정상 vs 악성)")),
            tooltip=["url", "구분", "url_length", "special_total"]
        ).properties(title="URL 길이와 특수문자 개수의 관계 (정상 vs 악성 통합 분포)", height=430)
        st.altair_chart(chart, use_container_width=True)
        n_sp = normal_df["special_total"].mean() if len(normal_df) > 0 else 0
        m_sp = mal_df["special_total"].mean() if len(mal_df) > 0 else 0
        st.info(f"💡 **근거 수치 요약**: 평균 특수문자 총합은 정상 **{n_sp:.2f}개** vs 악성 **{m_sp:.2f}개**이며, 길이가 길어지고 특수문자가 많아질수록 악성 URL 영역으로 퍼지는 패턴을 확인할 수 있습니다.")

    elif chart_option.startswith("6."):
        trap_df = df.groupby(["구분", "AI_판별_유형"]).size().reset_index(name="건수")
        chart = alt.Chart(trap_df).mark_bar(size=65).encode(
            x=alt.X("구분:N", title="실제 URL 정답", axis=alt.Axis(labelAngle=0)),
            y=alt.Y("건수:Q", title="URL 개수 (건)"),
            color=alt.Color(
                "AI_판별_유형:N",
                scale=alt.Scale(
                    domain=[
                        "일반 정상 (짧고 단순함)",
                        "복잡한 정상 (길고 특수문자 많음 → AI가 악성으로 오판 위험)",
                        "일반 악성 (길거나 HTTP 사용)",
                        "위장형 악성 (짧고 HTTPS 사용 → AI가 정상으로 오판 위험)"
                    ],
                    range=[normal_color, "#90CAF9", mal_color, "#FFAB91"]
                ),
                legend=alt.Legend(title="겉모습 기준 생성형 AI 판별 난이도 분류", orient="bottom", columns=2)
            ),
            tooltip=["구분", "AI_판별_유형", alt.Tooltip("건수:Q", format=",")]
        ).properties(title="범용 생성형 AI가 겉모습만 보고 오판하기 쉬운 함정 URL 분포", height=420)
        st.altair_chart(chart, use_container_width=True)
        trap_mal = (mal_df["AI_판별_유형"].str.startswith("위장형 악성")).mean() * 100 if len(mal_df) > 0 else 0
        trap_nor = (normal_df["AI_판별_유형"].str.startswith("복잡한 정상")).mean() * 100 if len(normal_df) > 0 else 0
        st.info(f"💡 **팀 질문 핵심 결론**: 악성 URL 중 **{trap_mal:.1f}%**는 길이가 짧고 HTTPS까지 갖춘 '위장형 악성'이고, 정상 URL 중 **{trap_nor:.1f}%**는 길고 특수문자가 많은 '복잡한 정상'입니다.")

    elif chart_option.startswith("7."):
        sub_df = df.sample(n=min(600, len(df)), random_state=42).copy()
        def short_cat(row):
            if row["구분"] == "정상 URL":
                return "정상 URL"
            if row["is_https"] == "HTTPS 사용" and row["url_length"] <= 40:
                return "위장형 악성 (짧고 HTTPS)"
            return "일반 악성 (길거나 HTTP)"
        sub_df["세부유형"] = sub_df.apply(short_cat, axis=1)
        counts = sub_df["세부유형"].value_counts().to_dict()
        sub_df["범례라벨"] = sub_df["세부유형"].map(lambda k: f"{k} {counts.get(k, 0)}건")
        label_order = [f"{k} {counts.get(k, 0)}건" for k in ["정상 URL", "위장형 악성 (짧고 HTTPS)", "일반 악성 (길거나 HTTP)"] if k in counts]

        max_x = min(int(sub_df["url_length"].quantile(0.98)) + 10, 150) if len(sub_df) > 0 else 100
        max_y = min(int(sub_df["special_total"].quantile(0.98)) + 3, 30) if len(sub_df) > 0 else 20

        pts = alt.Chart(sub_df).mark_point(filled=True, size=65, opacity=0.8).encode(
            x=alt.X("url_length:Q", title="URL 길이 (글자 수)", scale=alt.Scale(domain=[0, max_x], clamp=True)),
            y=alt.Y("special_total:Q", title="특수문자 총 개수 (개)", scale=alt.Scale(domain=[0, max_y], clamp=True)),
            color=alt.Color(
                "범례라벨:N",
                sort=label_order,
                scale=alt.Scale(range=["#90A4AE", "#5C85D6", "#1A365D"]),
                legend=alt.Legend(title=None, orient="top-right", labelFontSize=12)
            ),
            shape=alt.Shape(
                "범례라벨:N",
                sort=label_order,
                scale=alt.Scale(range=["triangle-up", "square", "circle"]),
                legend=alt.Legend(title=None, orient="top-right", labelFontSize=12)
            ),
            tooltip=["url", "세부유형", "url_length", "special_total"]
        )

        ref_line_df = pd.DataFrame({"x": [0, max_x], "y": [0, max_x * 0.2]})
        ref_line = alt.Chart(ref_line_df).mark_line(strokeDash=[5, 5], color="#222222", strokeWidth=1.5).encode(
            x="x:Q",
            y="y:Q"
        )
        note_text = alt.Chart(pd.DataFrame({"x": [max_x * 0.04], "y": [max_y * 0.92], "t": ["점선 위: 길이 대비 특수문자 밀도 높음"]})).mark_text(
            align="left", fontSize=12, color="#111111"
        ).encode(x="x:Q", y="y:Q", text="t:N")

        combined_chart = (pts + ref_line + note_text).properties(
            title="유형별(정상 · 위장형 악성 · 일반 악성) URL 길이 vs 특수문자 분포",
            height=430
        )
        st.altair_chart(combined_chart, use_container_width=True)
        st.info("💡 **그래프 해석**: 정상 URL(▲)은 좌측 하단(짧고 특수문자 적음)에 모이고, 일반 악성(●)은 우측으로 길게 뻗어 나갑니다. 반면 위장형 악성(■)은 정상 URL 구역과 겹쳐 있어 겉모습만으로는 구별이 어렵습니다.")

with tab2:
    st.subheader("결측치·이상치 처리 기준 (우리 팀의 뺄 값과 남길 값)")
    col_rule1, col_rule2 = st.columns(2)
    with col_rule1:
        st.success("**✅ 남길 값 (Keep)**\n- 검사 대상 웹 주소 문자열(`URL`) 및 정답 라벨(`label`)\n- 파생 변수: URL 길이, 특수문자 개수, HTTPS 여부, 숫자 개수, IP 포함 여부, 의심 키워드 여부")
    with col_rule2:
        st.error("**🗑️ 뺄 값 (Drop & Clean)**\n- `URL` 또는 `label`이 비어 있는 결측치(`NaN`·공백)\n- 소문자 변환 후 중복되는 `URL`\n- 도메인 점(`.`)이 없거나 길이 5자 미만인 이상 문자열")
    stage_df = pd.DataFrame({
        "전처리 단계": ["1. 원본 데이터", "2. 결측치 제거 후", "3. 중복·이상치 제거 후 (최종)"],
        "남은 행 수": [before_rows, after_na_rows, after_rows]
    })
    stage_chart = alt.Chart(stage_df).mark_bar(size=75, color=normal_color).encode(
        x=alt.X("전처리 단계:N", sort=None, axis=alt.Axis(labelAngle=0), title="전처리 진행 단계"),
        y=alt.Y("남은 행 수:Q", title="데이터 행 수 (건)"),
        tooltip=["전처리 단계", alt.Tooltip("남은 행 수:Q", format=",")]
    ).properties(title="전처리 단계별 데이터 행 수 변화", height=350)
    stage_text = stage_chart.mark_text(dy=-8, fontWeight="bold").encode(text=alt.Text("남은 행 수:Q", format=","))
    st.altair_chart(stage_chart + stage_text, use_container_width=True)

with tab3:
    st.subheader("원본 데이터 구조 및 결측치 현황")
    o1, o2, o3 = st.columns(3)
    o1.metric("원본 행 수", f"{df_raw.shape[0]:,} 행")
    o2.metric("원본 열 수", f"{df_raw.shape[1]:,} 열")
    o3.metric("전체 빈 값(Null) 수", f"{int(df_raw.isna().sum().sum()):,} 개")
    overview_df = pd.DataFrame({
        "열 이름": df_raw.columns,
        "자료형(dtype)": df_raw.dtypes.astype(str).values,
        "빈 값(Null) 개수": df_raw.isna().sum().values,
        "고유값(Unique) 개수": df_raw.nunique().values
    })
    st.dataframe(overview_df, use_container_width=True, hide_index=True)

with tab4:
    st.subheader("1) 데이터 분할 (방법 4번) 및 기준선 · 후보 모델 성능 비교 (방법 5~8번)")
    s1, s2, s3 = st.columns(3)
    s1.info(f"**전체 정제 데이터**: {after_rows:,}건 (100%)")
    s2.success(f"**훈련 데이터 (80%)**: {train_cnt:,}건 (모델 학습용)")
    s3.warning(f"**테스트 데이터 (20%)**: {test_cnt:,}건 (성능 검증용)")
    st.dataframe(eval_df, use_container_width=True, hide_index=True)
    eval_chart = alt.Chart(eval_df).mark_bar(size=45).encode(
        x=alt.X("정확도 (Accuracy):Q", title="테스트 정확도 (%)", scale=alt.Scale(domain=[0, 100])),
        y=alt.Y("모델 구분:N", sort="-x", title="모델 및 기준선"),
        color=alt.condition(
            alt.datum["모델 구분"] == "후보 3: 랜덤 포레스트 (Random Forest)",
            alt.value(normal_color),
            alt.value("#90A4AE")
        ),
        tooltip=["모델 구분", "정확도 (Accuracy)", "정밀도 (Precision)", "재현율 (Recall)", "F1 점수"]
    ).properties(title="기준선 vs 후보 분류 모델 테스트 정확도(%) 비교", height=280)
    eval_text = eval_chart.mark_text(align="left", dx=5, fontWeight="bold").encode(text="정확도 (Accuracy):Q")
    st.altair_chart(eval_chart + eval_text, use_container_width=True)
    st.divider()
    st.subheader("2) 직접 URL 입력 테스트: 데이터 학습 모델 vs AI 겉모습 직관 비교")
    test_url = st.text_input("검사할 URL을 입력하세요:", value="https://kisa-verify-login.com/auth")
    if test_url.strip():
        t_feat = extract_features(pd.Series([test_url]))
        pred_cls = rf_model.predict(t_feat[feature_cols])[0]
        pred_prob = rf_model.predict_proba(t_feat[feature_cols])[0][1] * 100
        is_https_val = t_feat["is_https_num"].iloc[0] == 1
        len_val = t_feat["url_length"].iloc[0]
        if is_https_val and len_val <= 40:
            ai_guess = "정상 URL로 오판 위험 (HTTPS이고 짧아서 겉모습만 보면 안전해 보임)"
        elif not is_https_val:
            ai_guess = "악성 의심 URL (HTTP 비암호화 프로토콜 사용)"
        else:
            ai_guess = "악성 의심 URL (주소가 길고 복잡한 경로 포함)"
        c_res1, c_res2 = st.columns(2)
        with c_res1:
            if pred_cls == 1:
                st.error(f"**[데이터 학습 모델 판별] 악성 URL** (악성 확률 {pred_prob:.1f}%)")
            else:
                st.success(f"**[데이터 학습 모델 판별] 정상 URL** (악성 확률 {pred_prob:.1f}%)")
        with c_res2:
            st.info(f"**[겉모습 직관 추론 시뮬레이션]** {ai_guess}")
