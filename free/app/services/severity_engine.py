"""
APO Severity Engine
===================
판정 규칙 중 조직마다 다른 부분은 프로파일(profiles/*.yaml)로 관리한다.
구형 customer_rules.json이 실행 디렉토리(또는 exe 인접 경로)에 있으면
하위호환으로 병합된다 — profile_loader.py 참고.
파일이 하나도 없으면 중립 기본값으로 동작한다.
"""

from datetime import date
from .schedule_utils import is_expired_schedule, is_always_schedule, get_schedule_date
from .ip_classifier import classify_traffic_type
from .profile_loader import load_profile, to_customer_rules

# ================================================================
# CUSTOMER_RULES — 활성 프로파일에서 파생 (구형 customer_rules.json 병합 포함).
# context에 customer_rules를 넘기지 않는 호출부(구형·테스트)용 폴백이다.
# ================================================================
CUSTOMER_RULES = to_customer_rules(load_profile())
# ================================================================

RISKY_SERVICES  = {"FTP", "TELNET", "TFTP", "RLOGIN", "RSH"}
AD_DNS_SERVICES = {"AD_AUTH", "DNS", "LDAP", "Kerberos", "LDAPS"}
ICMP_SERVICES   = {"ALL_ICMP", "ICMP_ALL", "PING", "ALL_ICMP_ALL"}
CONTROLLED_KW   = ["controlled"]

SEVERITY_META = {
    0: ("Unknown",  "Cannot assess — set User IP ranges first", "#F0EEE7"),
    1: ("Critical", "Disable, then monitor 30–90 days before removing", "#FFCCCC"),
    2: ("High",     "Review candidate — confirm before removing",       "#D3D1C7"),
    3: ("Medium",   "Review required",                          "#FFE0B2"),
    4: ("Medium",   "Review required",                          "#B5D4F4"),
    5: ("Low",      "Request ITS Ticket",                       "#FFF9C4"),
    6: ("Low",      "Request ITS Ticket",                       "#C0DD97"),
    7: ("None",     "Keep",                                     "#9FE1CB"),
}

# ── 조치 유형 ───────────────────────────────────────────────────────────────
# 등급(위험도)과 조치(무엇을 할 것인가)는 서로 다른 축이다. 등급만으로 정렬하면
# 성격이 다른 작업이 섞인다 — 예를 들어 등급 3에는 "추가 검토"와 "특정 서비스만
# 제거"가 함께 들어가고, 등급 7에는 "위험 아님"과 "예외 처리해 판정 안 함"이
# 함께 들어간다. 후자는 재검토 여지가 있는데 "안전"으로 읽히기 쉽다.
ACTION_DISABLE        = "DISABLE"          # 즉시 비활성화
ACTION_REVIEW_REMOVE  = "REVIEW_REMOVE"    # 검토 후보 — 확인 후 삭제
ACTION_DISABLE_FIRST  = "DISABLE_FIRST"    # 비활성화 후 모니터링
ACTION_SERVICE_REMOVE = "SERVICE_REMOVE"   # 특정 서비스만 제거 (정책은 유지)
ACTION_REVIEW         = "REVIEW"           # 추가 검토 필요
ACTION_TICKET         = "TICKET"           # 등록 요청
ACTION_NO_RISK        = "NO_RISK"          # 위험 아님
ACTION_APPROVED       = "APPROVED"         # 승인 확인됨 (유효 티켓)
ACTION_EXCLUDED       = "EXCLUDED"         # 예외로 판정하지 않음
ACTION_UNKNOWN        = "UNKNOWN"          # 판정 불가

ACTION_LABELS = {
    ACTION_DISABLE:        "Disable now",
    ACTION_REVIEW_REMOVE:  "Remove (already inert)",
    ACTION_DISABLE_FIRST:  "Disable & monitor",
    ACTION_SERVICE_REMOVE: "Remove service only",
    ACTION_REVIEW:         "Needs review",
    ACTION_TICKET:         "Register ticket",
    ACTION_NO_RISK:        "No risk",
    ACTION_APPROVED:       "Approved (ticket verified)",
    ACTION_EXCLUDED:       "Not assessed (exempted)",
    ACTION_UNKNOWN:        "Cannot assess",
}

# 리포트에 함께 실어야 하는 한계. 이 도구의 판정은 아래 데이터 위에 서 있고,
# 그 데이터가 언제 부정확해지는지 읽는 사람이 알아야 한다.
KNOWN_LIMITATIONS = [
    "Hit counters reset to zero when the device reboots or fails over to its HA "
    "peer. A low hit count does not prove a policy is unused.",
    "Last Used timestamps can be lost the same way. 'No record' is not the same "
    "as 'not used'.",
    "This analysis reads the configuration and usage statistics only. It cannot "
    "tell whether a policy is still needed by the business — confirm with the "
    "policy owner before removing anything.",
    "Request dates, requesters, and ticket IDs are read from policy names and "
    "depend on your naming convention. Names that do not follow it are not parsed.",
]


def derive_action(urgency: int, reason: str, recommended_action: str = "") -> str:
    """등급과 판정 근거로부터 조치 유형을 정한다.

    등급 숫자는 그대로 두고(기존 체계 유지), 조치 축만 따로 뽑는다.
    """
    r = (reason or "").lower()
    rec = (recommended_action or "").lower()

    if "remove risky services only" in rec:
        return ACTION_SERVICE_REMOVE
    if urgency == 0:
        return ACTION_UNKNOWN
    if urgency == 7:
        # 같은 7이라도 '봐도 문제없음'과 '예외라 안 봄'은 다르다.
        if r.startswith("action = deny") or "icmp only" in r:
            return ACTION_NO_RISK
        # 유효 티켓은 '검사를 안 한 것'이 아니라 '승인을 확인한 것'이다.
        # Not assessed로 표기하면 점검 누락처럼 읽힌다(실장비 대조 지적).
        if r.startswith("valid its"):
            return ACTION_APPROVED
        return ACTION_EXCLUDED
    if urgency == 1:
        return ACTION_DISABLE
    if urgency == 2:
        # 이미 꺼져 있거나 만료된 정책은 삭제 검토 단계,
        # 살아 있는데 미사용인 정책은 비활성화부터가 순서다.
        if "disabled" in r or "expired" in r:
            return ACTION_REVIEW_REMOVE
        return ACTION_DISABLE_FIRST
    if urgency in (3, 4):
        return ACTION_REVIEW
    return ACTION_TICKET

# URGENCY_LABELS 호환성 유지
URGENCY_LABELS = {k: v[0] for k, v in SEVERITY_META.items()}


def evaluate_severity(policy: dict, context: dict) -> dict:
    today       = context.get("today") or date.today()
    svc_groups  = context.get("service_groups", {})
    user_ranges = context.get("user_ranges", [])
    customer_rules = context.get("customer_rules")
    if customer_rules is None:
        customer_rules = CUSTOMER_RULES

    # 판정 임계값. context로 주면 그것을, 없으면 customer_rules에서, 그것도
    # 없으면 현행 CUSTOMER 값을 쓴다(하위호환 — 기존 호출부는 임계값을 넘기지 않는다).
    th = context.get("thresholds") or customer_rules.get("thresholds") or {}
    use_absolute_hit   = th.get("use_absolute_hit_threshold", True)
    su_multiplier      = th.get("su_hit_multiplier", 100)
    ss_hit_threshold   = th.get("ss_hit_threshold", 50)
    reg_fallback_year  = th.get("registration_fallback_year", 2021)
    # 미사용 판정 기간. 표준에 숫자 근거가 없으므로(docs/inventory.md §2.3)
    # 조직이 프로파일·UI로 조정한다. 365로 나누는 이유: _within_yrs가
    # days/365.25로 비교하므로 365.25로 나누면 기본값에서 경계일이 하루
    # 어긋난다(365/365.25 < 1.0). 365.0으로 나눠야 기존 '1년'과 정확히 같다.
    dormancy_days      = th.get("dormancy_days") or 365
    long_dormancy_days = th.get("long_dormancy_days") or 730
    ss_sched_age_years = th.get("ss_schedule_age_years") or 2
    dorm_yrs = dormancy_days / 365.0
    long_yrs = long_dormancy_days / 365.0
    # 판정 근거 문구용 라벨. 기본값이면 기존 문구를 그대로 유지한다(회귀 픽스처).
    dorm_lbl = "1yr" if dormancy_days == 365 else f"{dormancy_days}d"
    long_lbl = "2yr" if long_dormancy_days == 730 else f"{long_dormancy_days}d"
    mid_lbl  = "1~2yr" if (dormancy_days == 365 and long_dormancy_days == 730) \
               else f"{dorm_lbl}~{long_lbl}"

    # 서비스 분류 목록. 프로파일에서 주면 그것을, 없으면 내장 기본값을 쓴다.
    svc_cfg = context.get("services") or {}
    risky_services   = set(svc_cfg.get("risky") or RISKY_SERVICES)
    auth_dns_services = set(svc_cfg.get("auth_dns") or AD_DNS_SERVICES)
    icmp_services     = set(svc_cfg.get("icmp") or ICMP_SERVICES)

    # 규칙 on/off
    rules_cfg = context.get("rules") or {}
    icmp_only_is_keep = rules_cfg.get("icmp_only_is_keep", True)

    name         = policy.get("name") or ""
    action       = (policy.get("action") or "").lower()
    status       = (policy.get("status") or "").lower()
    schedule_val = policy.get("schedule") or "always"
    hit_count_raw = policy.get("hit_count")
    # "1,234" 같은 문자열이 int() 실패로 0이 되면 실사용 정책이 "Hit=0
    # (Unused)" Critical이 된다(감사 A5). 파싱 실패는 0이 아니라 '미상'이다.
    hit_count    = _parse_hit(hit_count_raw)
    hit_count_known = hit_count is not None
    hit_count    = hit_count or 0
    last_used    = _parse_date(policy.get("last_used"))
    request_date = _parse_date(policy.get("request_date"))
    ritm         = policy.get("ritm")
    has_ritm     = bool(ritm)

    src_names = policy.get("srcaddr_names") or []
    dst_names = policy.get("dstaddr_names") or []
    src_list = policy.get("srcaddr_display") or []
    dst_list = policy.get("dstaddr_display") or []
    svc_list = policy.get("service_display") or []

    expanded_svcs  = _expand(svc_list, svc_groups)
    traffic_type   = classify_traffic_type(src_list, dst_list, user_ranges)
    svc_any        = _is_any(svc_list)
    is_any_all     = _is_any(src_list) or _is_any(dst_list) or svc_any
    is_ad_dns      = bool(set(expanded_svcs) & auth_dns_services)
    is_risky       = bool(set(expanded_svcs) & risky_services)
    is_icmp_only   = bool(expanded_svcs) and set(expanded_svcs) <= icmp_services
    is_expired     = is_expired_schedule(schedule_val, today)
    is_always      = is_always_schedule(schedule_val)
    sched_date     = get_schedule_date(schedule_val)
    # 'controlled' 는 CUSTOMER 고객의 다중 방화벽 운영 관례다(출발지 인접
    # 방화벽에서 세부 정책을 정의하고 하위 방화벽은 범위를 넓혀 등록).
    # 범용 규칙이 아니므로 프로파일에서 온다 — 기본은 비어 있다(실장비
    # 대조에서 "범용적으로 이렇게 사용하지 않는다"로 확인, 2026-08-06).
    controlled_kw  = customer_rules.get("controlled_keywords", CONTROLLED_KW)
    all_temp_kw    = customer_rules.get("temp_keywords", []) + customer_rules.get("extra_temp_keywords", [])
    has_temp_kw    = any(_kw_in_name(name, kw) for kw in all_temp_kw)
    # 부분 문자열 매칭 — temp 키워드와 달리 경계를 요구하면 안 된다.
    # 실제 정책명이 "ControlledbySourceFW"처럼 붙여 쓴 형태라 경계가 없다.
    # 'controlled'는 길고 특징적인 단어라 오탐 위험도 낮다.
    has_controlled = any(kw.lower() in name.lower() for kw in controlled_kw)

    tags = _compute_tags(
        status, action, hit_count, hit_count_known, last_used, schedule_val,
        name, ritm, expanded_svcs, today, all_temp_kw, dormancy_days, dorm_lbl
    )

    def done(sev, reason, recommended=None):
        risk, rec, color = SEVERITY_META.get(sev, ("Unknown", "", "#F0EEE7"))
        rec = recommended or rec
        return {
            "urgency": sev, "risk_level": risk,
            "recommended_action": rec, "reason": reason,
            "action_type": derive_action(sev, reason, rec),
            "action_label": ACTION_LABELS.get(derive_action(sev, reason, rec), ""),
            "traffic_type": traffic_type, "color": color, "tags": tags,
        }

    if action != "accept":   # "deny", "" 빈 값 모두 deny 정책으로 처리
        return done(7, f"Action = Deny ('{action}')")
    # Disabled 정책은 예외 규칙들보다 우선 → 항상 2 (Deny만 그보다 먼저 7)
    if status in ("disabled", "disable"):
        # 사실 기반 판정 — 설정상 이미 무효라 "확인 후 삭제"할 게 없다.
        # 추론(미사용 추정)과 같은 문구를 쓰면 확실한 것이 불확실해 보인다
        # (2026-08-10 실장비 대조: 등급 2 전건이 이 문구를 지적).
        return done(2, "Status = Disabled",
                    recommended="Remove — disabled in the configuration, "
                                "so no traffic can match it")
    # 판정 순서 원칙(감사 A6·A7 + 재비판): 사실(deny·disabled)이 먼저,
    # 그다음 고객의 명시 지정(override), 그다음 '항상 Critical' 고위험 객체,
    # ICMP 예외 같은 일반 면제 규칙은 그 뒤다. 명시 지정이 일반 면제에
    # 지면 설정한 사람 입장에서 오버라이드가 소리 없이 무시된다.
    for obj, sev in customer_rules.get("severity_overrides", {}).items():
        if _in_obj(obj, name, src_list, dst_list, src_names, dst_names):
            return done(sev, f"Override: {obj} -> {sev}")
    for obj in customer_rules.get("high_risk_objects", []):
        if _in_obj(obj, name, src_list, dst_list, src_names, dst_names):
            return done(1, f"High-risk object: {obj}")
    # ICMP 전용 정책을 판정 대상에서 뺄지는 방화벽 위치에 달렸다.
    # NIST SP 800-41 r1 §4.1.4는 ICMP 전면 차단이 진단·성능 문제를 일으킨다고
    # 하면서도, 경계 방화벽에서는 허용 타입 외 차단을 권고한다. 내부 방화벽에서만
    # 타당한 규칙이라 프로파일로 켜고 끈다.
    if is_icmp_only and icmp_only_is_keep:
        return done(7, "Service = ICMP only")
    if has_ritm and not is_expired:
        return done(7, f"Valid ITS: {ritm}, Schedule valid")
    if is_any_all and has_controlled:
        return done(7, "Any/All + 'controlled' keyword")

    # 관리자 객체(admin_objects) 정책은 접근 자체가 필요하다고 보고 유지한다.
    # 다만 평문 프로토콜이 섞여 있으면 정책을 없애는 대신 '그 서비스만 제거'를
    # 권고한다. 예외를 무조건 Keep으로 두면 관리자 정책 안의 FTP·TELNET이
    # 검토 대상에서 통째로 사라진다(실 CUSTOMER config에서 6건 확인).
    # 정책 삭제·비활성(1·2)보다 우선순위가 낮은 3으로 분류한다.
    for obj in customer_rules.get("admin_objects", []):
        if _in_obj(obj, name, src_list, dst_list, src_names, dst_names):
            if is_risky:
                found = sorted(set(expanded_svcs) & risky_services)
                return done(
                    3,
                    f"Admin policy ({obj}) + risky service — remove service only: {', '.join(found)}",
                    recommended=f"Keep policy, remove risky services only ({', '.join(found)})",
                )
            # 여기 도달했다면 유효 티켓이 없다(티켓 검사가 앞에 있다).
            # 예외(면제)와 승인은 다른 축이다 — 역할상 정당한 접근이라도
            # 결재 기록이 없으면 등록을 요청해야 한다. Keep으로 덮으면
            # 미승인 정책이 영구히 검토 대상에서 사라진다(2026-08-10 대조).
            if traffic_type == "Server-User":
                return done(5, f"Admin policy ({obj}), no ticket ID — register")
            return done(6, f"Admin policy ({obj}), no ticket ID — register")

    if is_risky:
        found = set(expanded_svcs) & risky_services
        non_risky = [s for s in expanded_svcs if s and s not in risky_services]
        is_mixed = bool(non_risky)   # 위험 서비스 + 정상 서비스 혼합

        if is_mixed:
            if hit_count_known and hit_count > 0 and _within_yrs(last_used, today, dorm_yrs):
                # 혼합 + 활성 사용 → 위험 서비스 포트만 제거
                return done(
                    3,
                    f"Risky service mixed + active — remove: {', '.join(sorted(found))}",
                    recommended=f"Keep policy, remove risky services only ({', '.join(sorted(found))})",
                )
            return done(1, f"Risky service mixed + unused — remove: {', '.join(sorted(found))}")
        return done(1, f"Risky service only: {', '.join(sorted(found))}")

    src_dst_any = _is_any(src_list) or _is_any(dst_list)
    all_three_any = _is_any(src_list) and _is_any(dst_list) and svc_any

    if src_dst_any:
        if is_ad_dns:
            return done(6, "Src/Dst Any·All + AD/DNS service")
        if all_three_any:
            return done(1, "Src, Dst, Service all Any·All")
        if hit_count_known and hit_count > 0 and _within_yrs(last_used, today, dorm_yrs):
            if traffic_type == "Server-User":
                return done(3, f"Src/Dst Any·All + active (within {dorm_lbl}) + S-U")
            if traffic_type == "Server-Server":
                return done(4, f"Src/Dst Any·All + active (within {dorm_lbl}) + S-S")
            return done(3, f"Src/Dst Any·All + active (within {dorm_lbl})")
        if not hit_count_known:
            # 광범위 허용 + 사용량 미상 — 미사용 '확정' 서술 금지(감사 A2).
            # Any/All 자체가 검토 사유이므로 3으로 두고 CSV 로드를 안내한다.
            return done(3, "Src/Dst Any·All + usage unknown (no usage data) — review")
        if hit_count == 0:
            reason = "Src/Dst Any·All + unused (Hit=0)"
        elif last_used:
            reason = f"Src/Dst Any·All + dormant (last used > {dorm_lbl})"
        else:
            # 기록 없음 ≠ 장기 미사용 확정 (재비판 NEW-BUG). 등급 근거는
            # 광범위 허용 + 활성 사용 증거 부재이므로 1을 유지하되 정직하게 쓴다.
            reason = "Src/Dst Any·All + Hit>0 but no last-used record"
        return done(1, reason)

    if svc_any:   # 서비스만 ALL인 경우
        if is_ad_dns:
            return done(6, "Service ALL + AD/DNS")
        if hit_count_known and hit_count > 0 and _within_yrs(last_used, today, dorm_yrs):
            if traffic_type == "Server-User":
                return done(5, f"Service ALL + active (within {dorm_lbl}) + S-U")
            if traffic_type == "Server-Server":
                return done(4, f"Service ALL + active (within {dorm_lbl}) + S-S")
            return done(3, f"Service ALL + active (within {dorm_lbl})")
        if not hit_count_known:
            return done(3, "Service ALL + usage unknown (no usage data) — review")
        if hit_count == 0:
            reason = "Service ALL + unused (Hit=0)"
        elif last_used:
            reason = f"Service ALL + dormant (last used > {dorm_lbl})"
        else:
            # 기록 없음 ≠ 장기 미사용 확정 (재비판 NEW-BUG). 등급 근거는
            # 광범위 허용 + 활성 사용 증거 부재이므로 1을 유지하되 정직하게 쓴다.
            reason = "Service ALL + Hit>0 but no last-used record"
        return done(1, reason)
    if has_temp_kw and not has_ritm:
        if hit_count_known and hit_count > 0:
            if last_used and not _within_yrs(last_used, today, dorm_yrs):
                # Last Used >= dormancy
                if not _within_yrs(last_used, today, long_yrs):
                    # Last Used >= long dormancy → 삭제 후보
                    return done(2, f"Temp+NoTicket, Hit>0, Last Used >= {long_lbl}")
                # dormancy <= Last Used < long dormancy → DT 검토
                if traffic_type == "Server-User":
                    return done(3, f"Temp+NoTicket, Hit>0, Last Used {mid_lbl}, S-U")
                return done(4, f"Temp+NoTicket, Hit>0, Last Used {mid_lbl}, S-S")
            # Last Used < dormancy 또는 미상 → ITS 요청
            if traffic_type == "Server-User":
                return done(5, f"Temp+NoTicket, Hit>0, Last Used within {dorm_lbl}, S-U")
            return done(6, f"Temp+NoTicket, Hit>0, Last Used within {dorm_lbl}, S-S")
        if hit_count_known:
            return done(1, "Temp+NoTicket, Hit=0 (Unused)")
        # 사용량 미상(CSV 미로드)을 '미사용 확정'으로 승격하지 않는다(감사 A1,
        # KNOWN_LIMITATIONS "No record ≠ not used"). 임시 명명+무티켓 자체는
        # 검토 사유이므로 3(Needs review)으로 남긴다.
        return done(3, "Temp+NoTicket, usage unknown (no usage data) — review")

    if is_expired:
        return done(2, f"Schedule expired: {schedule_val}",
                    recommended=f"Remove — the schedule ended ({schedule_val}), "
                                "so no traffic can match it")

    if hit_count_known and hit_count == 0 and action == "accept":
        age = _age(request_date, today)
        if traffic_type == "Server-User":
            if age is None or age >= 1:
                return done(2, f"Hit=0, Accept, Server-User, age={_fmt(age)}")
        elif traffic_type == "Server-Server":
            if age is None:
                return done(4, "Hit=0, Accept, S-S, reg date unknown -> 4")
            if is_always:
                if age > 1:
                    return done(2, f"Hit=0, Accept, S-S, always, age={_fmt(age)}yr > 1")
            else:
                if sched_date:
                    # 만료된 스케줄은 위에서 이미 2로 확정됐으므로 여기 오는
                    # sched_date는 항상 미래다(sched_age < 0). 과거 스케줄용
                    # 상향(4) 분기는 도달 불가라 제거했다 — YYMMDD 전수 실험으로
                    # 확인(감사 A10). inventory.md R18의 2/4/6 서술은 2/6이 실제다.
                    sched_age = (today - sched_date).days / 365.25
                    return done(6, f"Hit=0, S-S, sched_age={_fmt(sched_age)}yr <= {ss_sched_age_years} -> 6")
                else:
                    if age > 1:
                        return done(2, f"Hit=0, S-S, age={_fmt(age)}yr > 1")

    if traffic_type == "Unknown":
        return done(0, "Unknown traffic type — set User IP ranges first")

    # 절대 hit 수 기준 저사용 판정.
    # 프로파일에서 끄면(use_absolute_hit_threshold=false) 이 두 블록을 건너뛴다.
    # 절대 수치는 트래픽 볼륨을 가정하고, hit 카운터는 재부팅·HA 페일오버로
    # 리셋되므로 조직 고유 기준일 때만 의미가 있다(docs/inventory.md Q4/Q9).
    if use_absolute_hit:
        if traffic_type == "Server-User" and su_multiplier is not None:
            age      = _age(request_date, today)
            reg_year = request_date.year if request_date else reg_fallback_year
            if reg_year is not None:
                threshold = (today.year - reg_year) * su_multiplier
                if hit_count_known and (age is None or age > 1) and hit_count < threshold:
                    # Last Used < dormancy → 최근 사용 중 → Severity 5 (ITS 요청)
                    if _within_yrs(last_used, today, dorm_yrs):
                        return done(5, f"S-U, Low hit ({hit_count}<{threshold}) + Last Used within {dorm_lbl} — ITS request")
                    return done(3, f"S-U, Hit {hit_count} < {threshold} ({today.year}-{reg_year}x{su_multiplier}), Last Used > {dorm_lbl}")

        if traffic_type == "Server-Server" and ss_hit_threshold is not None:
            age     = _age(request_date, today)
            eff_age = age if age is not None else (
                float(today.year - reg_fallback_year) if reg_fallback_year is not None else None
            )
            if hit_count_known and eff_age is not None and eff_age > 2 and hit_count < ss_hit_threshold:
                return done(4, f"S-S, age={_fmt(eff_age)}yr, Hit {hit_count} < {ss_hit_threshold}")

    for obj in customer_rules.get("user_segment_objects", []):
        if _in_obj(obj, name, src_list, dst_list, src_names, dst_names):
            return done(5, f"User-segment object: {obj}")
    if traffic_type == "Server-User":
        age = _age(request_date, today)
        # 등록일 미상을 0년(신규)으로 단정하면 사유가 거짓이 된다(감사 A9).
        if not has_ritm and age is not None and age <= 1:
            return done(5, "S-U, within 1yr, No ticket ID")
        return done(5, "S-U fallback")

    if is_ad_dns and hit_count_known and hit_count > 0:
        return done(6, "AD_AUTH or DNS, Hit > 0")
    for obj in customer_rules.get("infra_objects", []):
        if _in_obj(obj, name, src_list, dst_list, src_names, dst_names):
            return done(6, f"Infra object: {obj}")
    for obj in customer_rules.get("mgmt_objects", []):
        if _in_obj(obj, name, src_list, dst_list, src_names, dst_names):
            return done(6, f"Mgmt-segment object: {obj}")
    if traffic_type == "Server-Server":
        age = _age(request_date, today)
        if not has_ritm and age is not None and age <= 2:
            return done(6, "S-S, within 2yr, No ticket ID")
        if hit_count_known and hit_count >= 50:
            return done(6, f"S-S, Hit {hit_count} >= 50")
        return done(6, "S-S fallback")

    return done(0, "Cannot assess")


def _compute_tags(status, action, hit_count, hit_count_known, last_used_dt,
                  schedule_val, name, ritm, expanded_svcs, today, all_temp_kw,
                  dormancy_days=365, dorm_lbl="1yr") -> list:
    tags = []
    if status in ("disabled", "disable"):
        tags.append("Disabled")
    if hit_count_known and hit_count == 0:
        tags.append("No HitCount")
    if last_used_dt and (today - last_used_dt).days > dormancy_days:
        tags.append(f"Last Used > {dorm_lbl}")
    if is_expired_schedule(schedule_val, today):
        tags.append("Expired Schedule")
    if not name:
        tags.append("No Name")
    if not ritm:
        tags.append("No Ticket")
    if any(_kw_in_name(name, kw) for kw in all_temp_kw):
        tags.append("Temp Rule")
    if set(expanded_svcs) & RISKY_SERVICES:
        tags.append("Risky Service")
    if action != "accept":   # "deny", "" 빈 값 모두 Deny Rule 태그
        tags.append("Deny Rule")
    if bool(expanded_svcs) and set(expanded_svcs) <= ICMP_SERVICES:
        tags.append("ICMP Only")
    return tags


import re as _re

def _kw_in_name(name: str, kw: str) -> bool:
    """임시 키워드 매칭 — 영문 키워드는 단어 경계 필수.

    단순 부분문자열이면 "G**old**mine", "con**test**"가 임시 정책으로
    오판돼 Critical이 된다(감사 A3). 비ASCII(한글) 키워드는 언어 특성상
    경계 개념이 약해 부분 매칭을 유지한다.
    """
    if not name or not kw:
        return False
    if _re.search(r"[A-Za-z]", kw):
        # 경계는 '문자'만 본다. 숫자를 경계에 넣으면 "temp2"·"test11" 같은
        # 번호 붙은 임시 명명이 전부 미탐된다(재비판 NEW-BUG, 실 config
        # policy 1297 "test11"에서 발생). "attempt"(문자 연속)는 여전히 미매칭.
        return bool(_re.search(
            r"(?<![A-Za-z])" + _re.escape(kw) + r"(?![A-Za-z])",
            name, _re.IGNORECASE))
    return kw in name


def _is_any(val) -> bool:
    # "0.0.0.0/0": show full-configuration 추출 시 "all" 객체가 CIDR로 해석되는 경우
    if val is None:
        return True
    items = val if isinstance(val, list) else [val]
    return any(str(v).lower().strip() in ("all", "any", "", "0.0.0.0/0") for v in items)

def _in_obj(obj: str, name: str, src, dst, src_names=None, dst_names=None) -> bool:
    """정책이 예외 객체에 해당하는가.

    우선순위가 있다:
      1) **주소 객체 이름**과의 부분 일치 — 고객이 예외 목록에 적는 것이
         객체명이므로 이게 본 경로다. 그룹 객체도 여기서 걸린다.
      2) 펼쳐진 주소값(display) — 예외 목록에 CIDR을 적은 경우.
    정책 '이름'은 보지 않는다. "이름에 ADMIN이 들어간다"는 조직마다 다른
    명명 관례일 뿐인데, 그것만으로 정책 전체가 검사 면제되면 감사 도구로서
    위험하다(2026-08-10 대조 정책 583: DNS 정책이 이름 때문에 Keep 판정).
    예외는 고객이 실제로 등록한 **객체**로만 인정한다.
    """
    needle = obj.lower()
    for t in (src_names or []) + (dst_names or []):
        if needle in str(t).lower():
            return True
    for t in (src or []) + (dst or []):
        if needle in str(t).lower():
            return True
    return False

def _expand(svc_list, svc_groups: dict) -> list:
    """서비스 목록 전개 — 중첩 그룹 재귀 (순환 안전).

    1단계 전개만 하면 그룹 속 그룹의 TELNET 같은 위험 서비스를 놓친다
    (감사 A8). 파서의 expand_services와 같은 의미론으로 맞춘다.
    """
    out: set = set()
    stack = list(svc_list or [])
    seen_groups: set = set()
    while stack:
        item = stack.pop()
        if item in svc_groups:
            if item in seen_groups:
                continue
            seen_groups.add(item)
            stack.extend(svc_groups[item])
        else:
            out.add(item)
    return list(out)

def _int(val) -> int:
    try:
        return int(val or 0)
    except Exception:
        return 0

def _parse_hit(val):
    """hit count -> int 또는 None(미상). 천단위 콤마 허용, 쓰레기는 미상.

    nan/inf/"1e400"도 미상이다 — int() 변환이 ValueError/OverflowError를
    던지면 판정 전체가 죽는다(재비판 NEW-BUG).
    """
    if val is None:
        return None
    try:
        if isinstance(val, (int, float)):
            return int(val)
        t = str(val).strip().replace(",", "")
        if t in ("", "-", "N/A", "n/a"):
            return None
        return int(float(t))
    except (ValueError, TypeError, OverflowError):
        return None

def _age(reg_date, today: date):
    if not reg_date:
        return None
    return (today - reg_date).days / 365.25

def _within_yrs(dt, today: date, yrs: float) -> bool:
    if not dt:
        return False
    return (today - dt).days / 365.25 < yrs

def _fmt(v) -> str:
    if v is None:
        return "None"
    return f"{v:.1f}"

def _parse_date(val):
    """날짜/날짜시간 문자열 -> date. FortiGate GUI CSV의 다양한 형식 처리."""
    if not val:
        return None
    s = str(val).strip()
    if s in ("-", "N/A", "n/a", "never", ""):
        return None
    from datetime import datetime
    for fmt in (
        # FortiGate GUI CSV 실제 형식 (날짜+시간)
        "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M",    "%Y-%m-%d %H:%M",
        # 날짜만
        "%Y/%m/%d", "%Y-%m-%d", "%Y%m%d",
        "%d/%m/%Y", "%m/%d/%Y",
    ):
        try:
            return datetime.strptime(s, fmt).date()
        except Exception:
            continue
    return None
