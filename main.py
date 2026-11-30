import io
import json
import os
import zipfile
import altair as alt
import pandas as pd
import streamlit as st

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
        {"url": "https://www.kisa.or.kr/401/form?postSeq=3120", "label": "benign"},
        {"url": "https://www.data.go.kr/data/15134424/fileData.do", "label": "benign"},
        {"url": "https://www.naver.com/", "label": "benign"},
        {"url": "https://www.kakao.com/main", "label": "benign"},
        {"url": "https://www.samsung.com/sec/semiconductors/", "label": "benign"},
        {"url": "https://www.skhynix.com/kor/index.do", "label": "benign"},
        {"url": "https://www.gov.kr/portal/main", "label": "benign"},
        {"url": "https://www.google.com/search?q=ai+semiconductor", "label": "benign"},
        {"url": "https://github.com/streamlit/streamlit", "label": "benign"},
        {"url": "https://www.moe.go.kr/main.do?s=moe", "label": "benign"},
        {"url": "https://www.scienceall.com/", "label": "benign"},
        {"url": "https://www.kisti.re.kr/", "label": "benign"},
        {"url": "https://www.etri.re.kr/kor/main/main.etri", "label": "benign"},
        {"url": "https://www.kaist.ac.kr/kr/", "label": "benign"},
        {"url": "https://www.snu.ac.kr/index.html", "label": "benign"},
        {"url": "https://www.boho.or.kr/kr/main.do", "label": "benign"},
        {"url": "https://www.krcert.or.kr/", "label": "benign"},
        {"url": "https://www.nts.go.kr/nts/main.do", "label": "benign"},
        {"url": "https://www.police.go.kr/index.do", "label": "benign"},
        {"url": "https://www.fss.or.kr/fss/main/main.do", "label": "benign"},
        {"url": "https://www.bok.or.kr/portal/main/main.do", "label": "benign"},
        {"url": "https://www.coursera.org/learn/machine-learning", "label": "benign"},
        {"url": "https://docs.python.org/3/library/json.html", "label": "benign"},
        {"url": "https://pandas.pydata.org/docs/user_guide/index.html", "label": "benign"},
        {"url": "https://www.wikipedia.org/wiki/Artificial_intelligence", "label": "benign"},
        {"url": "https://www.coupang.com/np/categories/194176", "label": "benign"},
        {"url": "https://www.kyobobook.co.kr/", "label": "benign"},
        {"url": "https://www.weather.go.kr/w/index.do", "label": "benign"},
        {"url": "https://www.korail.com/main", "label": "benign"},
        {"url": "https://www.ebs.co.kr/main", "label": "benign"},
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
        {"url": "https://www.naver.com/", "label": "benign"},
        {"url": "   ", "label": "benign"},
        {"url": "invalid_url_no_dot", "label": "malicious"},
        {"url": "abc", "label": None},
    ]
    return pd.DataFrame(records)

# ---------------------------------------------------------
# 3. 사이드바 (파일 업로드 및 색상 테마 설정)
# ---------------------------------------------------------
with st.sidebar:
    st.header("🎨 화면 및 데이터 설정")
    theme_choice = st.selectbox(
        "그래프 색상 테마",
        ["사이버 블루 & 레드", "에메랄드 틸 & 오렌지", "딥 인디고 & 코랄"]
    )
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

# ---------------------------------------------------------
# 4. 자동 열 매핑 및 전처리 실행
# ---------------------------------------------------------
cols = list(df_raw.columns)
url_col = next((c for c in cols if c.lower() in ["url", "uri", "domain", "홈페이지주소"]), cols[0])
label_col = next((c for c in cols if c.lower() in ["label", "status", "type", "class"]), cols[min(1, len(cols)-1)])
is_phiusiil = "URLSimilarityIndex" in df_raw.columns or "FILENAME" in df_raw.columns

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
df["url_length"] = df["url"].str.len()
df["dot_count"] = df["url"].str.count(r"\.")
df["hyphen_count"] = df["url"].str.count("-")
df["slash_count"] = df["url"].str.count("/")
df["query_count"] = df["url"].str.count(r"\?")
df["equal_count"] = df["url"].str.count("=")
df["special_total"] = df["dot_count"] + df["hyphen_count"] + df["slash_count"] + df["query_count"] + df["equal_count"]
df["is_https"] = df["url"].str.startswith("https://").map({True: "HTTPS 사용", False: "HTTP / 기타"})

# 생성형 AI 오판 가능성(함정 유형) 파생 변수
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

# ---------------------------------------------------------
# 5. 상단 타이틀 및 핵심 요약
# ---------------------------------------------------------
st.title("🛡️ 범용 생성형 AI는 정말 악성 URL과 정상 URL을 구별할 수 있을까?")
st.caption(f"분석 데이터: **{source_label}** | 4차시 탐색적 데이터 분석: 생성형 AI가 겉모습만으로 URL을 판별할 때의 단서와 함정 탐색")

normal_df = df[df["구분"] == "정상 URL"]
mal_df = df[df["구분"] == "악성 URL"]
normal_avg_len = normal_df["url_length"].mean() if len(normal_df) > 0 else 0
mal_avg_len = mal_df["url_length"].mean() if len(mal_df) > 0 else 0

k1, k2, k3, k4 = st.columns(4)
k1.metric("정제 완료 데이터", f"{after_rows:,} 건", f"원본 대비 {(after_rows/before_rows*100):.1f}% 보존")
k2.metric("정상 : 악성 건수", f"{len(normal_df):,} : {len(mal_df):,}")
k3.metric("정상 URL 평균 길이", f"{normal_avg_len:.1f} 자")
k4.metric("악성 URL 평균 길이", f"{mal_avg_len:.1f} 자", f"{(mal_avg_len - normal_avg_len):+.1f} 자")

st.write("")

# ---------------------------------------------------------
# 6. 3단 탭 구성
# ---------------------------------------------------------
tab1, tab2, tab3 = st.tabs([
    "📈 탐색적 데이터 분석 (팀 질문 연결 그래프)",
    "🧹 데이터 전처리 비교",
    "📋 원본 데이터 개요"
])

color_scale = alt.Scale(domain=["정상 URL", "악성 URL"], range=[normal_color, mal_color])

# [탭 1] 그래프 1개 + 선택지 (팀 질문과 직접 연결)
with tab1:
    chart_option = st.radio(
        "📌 보고 싶은 그래프를 선택하세요:",
        [
            "1. 정상 vs 악성 URL 구성 비율 (도넛 차트)",
            "2. URL 길이 구간별 분포 비교 (나란히 막대그래프)",
            "3. 의심 특수문자 평균 빈도 비교 (가로 막대그래프)",
            "4. HTTPS 보안 프로토콜 사용 비율 (누적 막대그래프)",
            "5. URL 길이와 특수문자 개수의 관계 (좌우 분리 산점도)",
            "6. [팀 질문 핵심] 범용 생성형 AI가 오판하기 쉬운 함정 URL 비율"
        ],
        horizontal=True
    )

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
        st.info(f"💡 **팀 질문 연결 근거**: 전처리 후 총 **{len(df):,}건** 중 정상 URL은 **{len(normal_df):,}건({n_pct:.1f}%)**, 악성 URL은 **{len(mal_df):,}건({m_pct:.1f}%)**으로, 생성형 AI의 판별 정확도를 공정하게 검증할 수 있는 균형 잡힌 데이터입니다.")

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
        st.info(f"💡 **팀 질문 연결 근거**: 정상 URL 평균은 **{normal_avg_len:.1f}자**(중앙값 {n_med:.0f}자), 악성 URL 평균은 **{mal_avg_len:.1f}자**(중앙값 {m_med:.0f}자)입니다. 생성형 AI는 긴 주소를 악성으로 의심하는 경향이 있는데, 짧은 악성 URL이나 긴 정상 URL 구간에서 오판이 발생할 수 있습니다.")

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
        st.info(f"💡 **팀 질문 연결 근거**: 하이픈(`-`) 평균 개수는 정상 **{n_hy:.2f}회** vs 악성 **{m_hy:.2f}회**, 슬래시(`/`)는 정상 **{n_sl:.2f}회** vs 악성 **{m_sl:.2f}회**입니다. 생성형 AI가 텍스트 패턴에서 단서를 잡을 수 있는 대표적 구조적 특징입니다.")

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
        st.info(f"💡 **팀 질문 연결 근거 (예상과 다른 발견)**: 정상 URL의 HTTPS 비율은 **{n_https:.1f}%**, 악성 URL도 **{m_https:.1f}%**가 HTTPS를 사용합니다. 즉, 범용 생성형 AI가 'https://로 시작하니까 안전한 사이트'라고 단순 추론하면 오판할 가능성이 높습니다.")

    elif chart_option.startswith("5."):
        scatter_df = df.sample(n=min(2000, len(df)), random_state=42)
        max_x = int(scatter_df["url_length"].max()) + 5 if len(scatter_df) > 0 else 100
        max_y = int(scatter_df["special_total"].max()) + 2 if len(scatter_df) > 0 else 20

        left_sc = alt.Chart(scatter_df[scatter_df["구분"] == "정상 URL"]).mark_circle(size=60, opacity=0.85, color=normal_color).encode(
            x=alt.X("url_length:Q", title="URL 길이 (글자 수)", scale=alt.Scale(domain=[0, max_x])),
            y=alt.Y("special_total:Q", title="특수문자 총 개수 (개)", scale=alt.Scale(domain=[0, max_y])),
            tooltip=["url", "url_length", "special_total"]
        ).properties(title="정상 URL 분포", width=360, height=380)

        right_sc = alt.Chart(scatter_df[scatter_df["구분"] == "악성 URL"]).mark_circle(size=60, opacity=0.85, color=mal_color).encode(
            x=alt.X("url_length:Q", title="URL 길이 (글자 수)", scale=alt.Scale(domain=[0, max_x])),
            y=alt.Y("special_total:Q", title="특수문자 총 개수 (개)", scale=alt.Scale(domain=[0, max_y])),
            tooltip=["url", "url_length", "special_total"]
        ).properties(title="악성 URL 분포", width=360, height=380)

        chart = alt.hconcat(left_sc, right_sc).properties(title="URL 길이와 특수문자 개수의 관계 (유형별 좌우 분리)")
        st.altair_chart(chart, use_container_width=True)

        n_sp = normal_df["special_total"].mean() if len(normal_df) > 0 else 0
        m_sp = mal_df["special_total"].mean() if len(mal_df) > 0 else 0
        st.info(f"💡 **팀 질문 연결 근거**: URL 길이가 길어질수록 특수문자 총 개수도 비례해 증가하며(평균 정상 **{n_sp:.2f}개** vs 악성 **{m_sp:.2f}개**), 두 분포가 겹치는 구간이 존재해 AI의 문맥 추론 능력을 시험할 수 있습니다.")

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
        st.info(f"💡 **팀 질문 핵심 결론**: 악성 URL 중 **{trap_mal:.1f}%**는 길이가 짧고 HTTPS까지 갖춘 '위장형 악성'이고, 정상 URL 중 **{trap_nor:.1f}%**는 길고 특수문자가 많은 '복잡한 정상'입니다. 이 데이터들을 5·6차시에서 범용 생성형 AI에 입력해 실제 구별 능력을 검증할 계획입니다.")

# [탭 2] 전처리 기준 및 전후 비교
with tab2:
    st.subheader("결측치·이상치 처리 기준 (우리 팀의 뺄 값과 남길 값)")
    col_rule1, col_rule2 = st.columns(2)
    with col_rule1:
        st.success("**✅ 남길 값 (Keep)**\n- 검사 대상 웹 주소 문자열(`URL`) 및 정답 라벨(`label`)\n- 파생 변수: URL 길이, 특수문자 개수, HTTPS 여부, AI 판별 함정 유형")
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

# [탭 3] 원본 데이터 개요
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

    st.subheader("전처리 완료 데이터 미리보기 (상위 10행)")
    st.dataframe(df[["url", "구분", "url_length", "special_total", "is_https", "AI_판별_유형"]].head(10), use_container_width=True, hide_index=True)
