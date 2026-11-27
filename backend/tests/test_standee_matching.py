"""
Unit tests for Standee & Real-World OCR Context Extraction:
- Không có từ khoá 'Số tài khoản' / 'STK'
- Dãy số tài khoản đặt bên trên, bên dưới, bên trái, bên phải QR
- Lỗi OCR phổ biến: ký tự 'O' thay cho '0', 'l' thay cho '1'
- Tên viết dạng Title Case: 'Nguyễn Văn A'
- Trích xuất tên lân cận số tài khoản trên standee
- VietQR không có Tag 59 nhưng standee có tên chủ quán
"""
from app.models.schemas import AlertCode
from app.services.context_extractor import TextLine, extract_context
from app.services.fuzzy_matcher import fuzzy_match_and_alert
from app.services.vietqr_parser import parse_vietqr


def _tlv(tag: str, value: str) -> str:
    return f"{tag}{len(value):02d}{value}"


def _crc(data: str) -> str:
    crc = 0xFFFF
    for b in data.encode("utf-8"):
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def make_vietqr(bin_code: str, account: str, name: str = None) -> str:
    beneficiary = _tlv("00", bin_code) + _tlv("01", account)
    tag38 = _tlv("00", "A000000727") + _tlv("01", beneficiary) + _tlv("02", "QRIBFTTA")
    body = _tlv("00", "01") + _tlv("01", "11") + _tlv("38", tag38) + _tlv("53", "704") + _tlv("58", "VN")
    if name:
        body += _tlv("59", name)
    body += "6304"
    return body + _crc(body)


def test_standee_no_stk_keyword_matches_tlv():
    """
    Standee thực tế không có nhãn 'STK' hay 'Số tài khoản'.
    Chỉ in dãy số và tên bên dưới mã QR.
    Hệ thống dùng TLV target_vietqr để nhận diện chính xác STK.
    """
    v_qr = parse_vietqr(make_vietqr("970422", "0388123456"))  # MBBank
    # Giả lập mã QR ở giữa (100, 100, 200, 200)
    # Phía dưới QR: tên chủ quán, dãy số tài khoản, tên ngân hàng
    ctx_lines = [
        TextLine("QUÉT MÃ THANH TOÁN", cx=200, cy=80, relative_pos="above"),
        TextLine("NGUYỄN VĂN A", cx=200, cy=320, relative_pos="below"),
        TextLine("0388123456", cx=200, cy=350, relative_pos="below"),
        TextLine("MBBank", cx=200, cy=380, relative_pos="below"),
    ]

    ctx = extract_context(ctx_lines, qr_bbox=(100, 100, 200, 200), source="ocr", target_vietqr=v_qr)
    match, code, color, title, msg, rec = fuzzy_match_and_alert(v_qr, ctx)

    assert code == AlertCode.CONTEXT_CONSISTENT
    assert match.account_status == "match"
    assert match.bank_status == "match"
    # Tên trên standee được bóc tách và gợi ý người dùng
    assert ctx.account_name == "NGUYEN VAN A"


def test_standee_ocr_typo_letter_o_instead_of_zero():
    """
    OCR bị nhầm chữ 'O' thành số '0' trong dãy số: O388123456 thay vì 0388123456.
    Bộ chuẩn hoá clean_ocr_digits phải tự động phục hồi và khớp thành công.
    """
    v_qr = parse_vietqr(make_vietqr("970436", "0388123456"))  # VCB
    ctx_lines = [
        TextLine("O388123456", cx=200, cy=320, relative_pos="below"),
        TextLine("Trần Văn Bình", cx=200, cy=350, relative_pos="below"),
    ]

    ctx = extract_context(ctx_lines, qr_bbox=(100, 100, 200, 200), source="ocr", target_vietqr=v_qr)
    match, code, *_ = fuzzy_match_and_alert(v_qr, ctx)

    assert code == AlertCode.CONTEXT_CONSISTENT
    assert match.account_status == "match"
    assert ctx.account_name == "TRAN VAN BINH"


def test_standee_title_case_vietnamese_name():
    """
    Tên người nhận in Title Case có dấu tiếng Việt 'Lê Thị Thu Thảo'
    không có nhãn 'Chủ tài khoản', nằm ngay trên mã QR.
    """
    v_qr = parse_vietqr(make_vietqr("970407", "1903456789"))  # TCB
    ctx_lines = [
        TextLine("Lê Thị Thu Thảo", cx=200, cy=70, relative_pos="above"),
        TextLine("Techcombank", cx=200, cy=90, relative_pos="above"),
        TextLine("1903 456 789", cx=200, cy=330, relative_pos="below"),
    ]

    ctx = extract_context(ctx_lines, qr_bbox=(100, 100, 200, 200), source="ocr", target_vietqr=v_qr)
    match, code, *_ = fuzzy_match_and_alert(v_qr, ctx)

    assert code == AlertCode.CONTEXT_CONSISTENT
    assert match.account_status == "match"
    assert match.bank_status == "match"
    assert ctx.account_name == "LE THI THU THAO"


def test_standee_personal_qr_without_tag59_surfaces_standee_name():
    """
    Mã VietQR tĩnh cá nhân KHÔNG CÓ Tag 59 (tên chủ thẻ trong QR = None).
    Standee in 'VŨ ĐÌNH TRỌNG'.
    Hệ thống phải gán tên từ standee vào ocr_data.account_name để hiển thị cho người dùng đối soát.
    """
    v_qr = parse_vietqr(make_vietqr("970423", "00001234567"))  # TPBank, không có Tag 59
    assert v_qr.account_name is None

    ctx_lines = [
        TextLine("TPBank", cx=200, cy=60, relative_pos="above"),
        TextLine("00001234567", cx=200, cy=320, relative_pos="below"),
        TextLine("Vũ Đình Trọng", cx=200, cy=350, relative_pos="below"),
    ]

    ctx = extract_context(ctx_lines, qr_bbox=(100, 100, 200, 200), source="ocr", target_vietqr=v_qr)
    match, code, color, title, msg, rec = fuzzy_match_and_alert(v_qr, ctx)

    assert code == AlertCode.CONTEXT_CONSISTENT
    assert ctx.account_name == "VU DINH TRONG"
    # Thông điệp alert phải chứa thông tin tên chủ quầy trên standee
    assert "VU DINH TRONG" in msg


def test_standee_fraud_tampered_qr_detects_all_mismatches():
    """
    Kịch bản dán đè mã QR lừa đảo:
    Standee của cửa hàng: BIDV, số tài khoản 7351434495, tên NGUYEN QUOC THINH (không nhãn STK).
    Kẻ gian dán đè mã QR của: TPBank, STK 09392764131, tên HO CHI HAI.
    Hệ thống phải phát hiện MISMATCH trên cả 3 trường và kích hoạt CRITICAL_MISMATCH.
    """
    fake_qr = parse_vietqr(make_vietqr("970423", "09392764131", "HO CHI HAI"))  # TPBank
    ctx_lines = [
        TextLine("BIDV", cx=200, cy=70, relative_pos="above"),
        TextLine("NGUYỄN QUỐC THỊNH", cx=200, cy=320, relative_pos="below"),
        TextLine("7351434495", cx=200, cy=350, relative_pos="below"),
    ]

    ctx = extract_context(ctx_lines, qr_bbox=(100, 100, 200, 200), source="ocr", target_vietqr=fake_qr)
    match, code, color, title, msg, rec = fuzzy_match_and_alert(fake_qr, ctx)

    assert code == AlertCode.CRITICAL_MISMATCH
    assert match.bank_status == "mismatch"
    assert match.account_status == "mismatch"
    assert match.name_status == "mismatch"
    # Số in trên standee phải được so sánh và hiển thị
    checks = {c.field: c for c in match.checks}
    assert checks["account"].context_value == "7351434495"
    assert checks["account"].status == "mismatch"
    assert checks["bank"].context_value == "BIDV"
    assert checks["name"].context_value == "NGUYEN QUOC THINH"
    assert checks["name"].status == "mismatch"


# ─── Exact match không nhãn không được che STK có nhãn khác QR (Adversary A2) ──────
def test_attacker_printed_account_does_not_hide_labeled_mismatch():
    """
    Sticker dán đè in thêm STK của kẻ gian (không nhãn) ngay dưới QR; QR không có Tag 59.
    Standee gốc vẫn in rõ 'STK: <STK thật>' → phải là CRITICAL_MISMATCH, không được xanh lá.
    """
    fake_qr = parse_vietqr(make_vietqr("970407", "9999988888"))  # TCB, không Tag 59
    ctx_lines = [
        TextLine("Techcombank", cx=200, cy=60, relative_pos="above"),
        TextLine("STK: 1903 6789 0123", cx=200, cy=320, relative_pos="below"),
        TextLine("NGUYEN VAN A", cx=200, cy=350, relative_pos="below"),
        TextLine("9999988888", cx=200, cy=310, relative_pos="below"),
    ]
    ctx = extract_context(ctx_lines, qr_bbox=(100, 100, 200, 200), source="ocr", target_vietqr=fake_qr)
    match, code, *_ = fuzzy_match_and_alert(fake_qr, ctx)

    assert code == AlertCode.CRITICAL_MISMATCH
    assert match.account_status == "mismatch"
    checks = {c.field: c for c in match.checks}
    assert checks["account"].context_value == "190367890123"


def test_two_labeled_accounts_are_conflict_not_match():
    """Cả STK của QR và một STK khác đều có nhãn → cảnh báo (PARTIAL_MATCH), không báo khớp."""
    v_qr = parse_vietqr(make_vietqr("970407", "9999988888"))
    ctx_lines = [
        TextLine("Techcombank", cx=200, cy=60, relative_pos="above"),
        TextLine("STK: 1903 6789 0123", cx=200, cy=320, relative_pos="below"),
        TextLine("STK: 9999988888", cx=200, cy=350, relative_pos="below"),
    ]
    ctx = extract_context(ctx_lines, qr_bbox=(100, 100, 200, 200), source="ocr", target_vietqr=v_qr)
    match, code, *_ = fuzzy_match_and_alert(v_qr, ctx)

    assert code == AlertCode.PARTIAL_MATCH
    assert match.account_status == "conflict"



def test_labeled_match_with_unlabeled_other_number_still_matches():
    """STK có nhãn trùng QR + một số không nhãn khác (hotline) → vẫn khớp, không false positive."""
    v_qr = parse_vietqr(make_vietqr("970407", "1903456789"))
    ctx_lines = [
        TextLine("Techcombank", cx=200, cy=60, relative_pos="above"),
        TextLine("STK: 1903 456 789", cx=200, cy=320, relative_pos="below"),
        TextLine("0912345678", cx=200, cy=350, relative_pos="below"),
    ]
    ctx = extract_context(ctx_lines, qr_bbox=(100, 100, 200, 200), source="ocr", target_vietqr=v_qr)
    match, code, *_ = fuzzy_match_and_alert(v_qr, ctx)

    assert code == AlertCode.CONTEXT_CONSISTENT
    assert match.account_status == "match"


def test_labeled_ocr_variant_of_qr_account_is_not_conflict():
    """STK có nhãn bị OCR đọc lệch 1 chữ số + số không nhãn trùng QR → không coi là mâu thuẫn."""
    v_qr = parse_vietqr(make_vietqr("970407", "1903456789"))
    ctx_lines = [
        TextLine("STK: 1903456780", cx=200, cy=320, relative_pos="below"),
        TextLine("1903456789", cx=200, cy=350, relative_pos="below"),
    ]
    ctx = extract_context(ctx_lines, qr_bbox=(100, 100, 200, 200), source="ocr", target_vietqr=v_qr)
    match, code, *_ = fuzzy_match_and_alert(v_qr, ctx)

    assert match.account_status == "match"
    assert code == AlertCode.CONTEXT_CONSISTENT


# ─── Ảnh chụp thực tế: tài khoản định danh chữ-số, tài khoản che một phần, menu/Wi-Fi/SĐT ──
def test_real_tcb_merchant_standee_alphanumeric_and_menu_isolation():
    """Standee Techcombank SmartPOS (MS00P...) đặt cạnh menu quán 'Bạc Xỉu Đá' và icon 👤 trước tên."""
    v_qr = parse_vietqr(make_vietqr("970407", "MS00P00000000795006"))
    qr_bbox = (299, 315, 204, 184)
    lines = [
        TextLine("d Cold Brow", cx=46.5, cy=92.0, w=89.0, h=14.0),
        TextLine("Bac Xiu Da", cx=402.5, cy=225.0, w=115.0, h=19.0),
        TextLine("MS00P00000000795006", cx=403.0, cy=247.5, w=202.0, h=18.0),
        TextLine("boAaica chuDst", cx=65.5, cy=254.0, w=125.0, h=14.0),
        TextLine("TECHCOMBANK", cx=379.5, cy=284.5, w=135.0, h=18.0),
        TextLine("Tra", cx=55.5, cy=320.5, w=39.0, h=21.0),
        TextLine("VIETOR", cx=357.0, cy=525.0, w=89.1, h=19.0),
        TextLine("napas247", cx=442.25, cy=525.25, w=92.0, h=18.0),
        TextLine("QDOAN THIDIEU", cx=399.75, cy=598.5, w=128.0, h=15.0),
        TextLine("66886688979", cx=397.25, cy=616.0, w=107.0, h=15.0),
    ]
    ctx = extract_context(lines, qr_bbox=qr_bbox, source="ocr", target_vietqr=v_qr)
    match, code, _, _, msg, _ = fuzzy_match_and_alert(v_qr, ctx)

    assert code == AlertCode.CONTEXT_CONSISTENT
    assert match.bank_status == "match"
    assert match.account_status == "match"
    checks = {c.field: c for c in match.checks}
    # Giữ nguyên mã tài khoản chữ-số, không bóc mất ký tự chữ thành "0000000000795006"
    assert checks["account"].context_value == "MS00P00000000795006"
    # Tên lấy đúng người nhận DOAN THI DIEU (bỏ nhiễu icon Q, tách THIDIEU), không lấy "BAC XIU DA"
    assert ctx.account_name == "DOAN THI DIEU"
    assert "DOAN THI DIEU" in msg
    assert "BAC XIU DA" not in msg
    # Menu bên trái không lọt vào khối thanh toán chính
    assert "Tra" not in ctx.payment_blocks[0]["lines"]
    assert "boAaica chuDst" not in ctx.payment_blocks[0]["lines"]


def test_real_tcb_merchant_standee_prefix_tamper_is_caught():
    """Kẻ gian sửa phần tiền tố chữ cái của tài khoản định danh (XX00P... thay vì MS00P...) → không được báo khớp."""
    tampered_qr = parse_vietqr(make_vietqr("970407", "XX00P00000000795006"))
    qr_bbox = (299, 315, 204, 184)
    lines = [
        TextLine("MS00P00000000795006", cx=403.0, cy=247.5, w=202.0, h=18.0),
        TextLine("TECHCOMBANK", cx=379.5, cy=284.5, w=135.0, h=18.0),
        TextLine("QDOAN THIDIEU", cx=399.75, cy=598.5, w=128.0, h=15.0),
    ]
    ctx = extract_context(lines, qr_bbox=qr_bbox, source="ocr", target_vietqr=tampered_qr)
    match, code, *_ = fuzzy_match_and_alert(tampered_qr, ctx)
    assert code != AlertCode.CONTEXT_CONSISTENT
    assert match.account_status in ("near", "mismatch")


def test_real_vcb_wall_menu_ignores_wifi_pass_and_phone_pair():
    """Bảng menu quán ăn có Wifi/Pass:68686868, cặp SĐT 0964753969-050151 và sticker VCB bị che một phần (MCVCBNP82)."""
    v_qr = parse_vietqr(make_vietqr("970436", "NP82501634576235VCB"))
    qr_bbox = (328, 397, 162, 162)
    lines = [
        TextLine("WifiBün Moc35", cx=397.75, cy=137.25, w=383.0, h=40.2),
        TextLine("Pass:68686868", cx=399.0, cy=204.25, w=359.9, h=39.1),
        TextLine("Vietcombank-Bun Moc Cha", cx=404.0, cy=266.0, w=428.8, h=30.1),
        TextLine("TRANTHITHANHLOAN", cx=404.75, cy=313.25, w=374.5, h=28.1),
        TextLine("MCVCBNP82", cx=378.5, cy=633.5, w=131.0, h=15.0),
        TextLine("s6taikhoanthom.chiau", cx=414.0, cy=658.75, w=171.0, h=18.0),
        TextLine("0964753969-050151", cx=303.5, cy=704.5, w=599.0, h=36.0),
    ]
    ctx = extract_context(lines, qr_bbox=qr_bbox, source="ocr", target_vietqr=v_qr)
    match, code, _, _, msg, _ = fuzzy_match_and_alert(v_qr, ctx)

    # Không bao giờ gộp 2 SĐT thành 16 số hay lấy Pass:68686868 làm STK
    assert "0964753969050151" not in ctx.account_numbers
    assert "68686868" not in ctx.account_numbers
    # Không lấy tên Wi-Fi hay tên ngân hàng-món ăn làm chủ tài khoản
    assert ctx.account_name == "TRAN THI THANH LOAN"
    assert all("WIFI" not in n.name for n in ctx.name_candidates)
    # Tài khoản bị che một phần: khớp đầu NP82 nhưng KHÔNG báo an toàn tuyệt đối (phải INSUFFICIENT_CONTEXT)
    assert code == AlertCode.INSUFFICIENT_CONTEXT
    assert match.bank_status == "match"
    assert match.account_source == "masked_ref"
    assert "TRAN THI THANH LOAN" in msg
    assert "NP82..." in msg


def test_real_vcb_masked_ref_still_catches_swapped_qr_attack():
    """Kẻ gian dán đè QR khác (STK 0123456789 không bắt đầu bằng NP82) lên sticker MC VCB NP82... → vẫn bắt CRITICAL_MISMATCH."""
    fake_qr = parse_vietqr(make_vietqr("970436", "0123456789"))
    qr_bbox = (328, 397, 162, 162)
    lines = [
        TextLine("Vietcombank-Bun Moc Cha", cx=404.0, cy=266.0, w=428.8, h=30.1),
        TextLine("TRANTHITHANHLOAN", cx=404.75, cy=313.25, w=374.5, h=28.1),
        TextLine("MCVCBNP82", cx=378.5, cy=633.5, w=131.0, h=15.0),
        TextLine("s6taikhoanthom.chiau", cx=414.0, cy=658.75, w=171.0, h=18.0),
        TextLine("0964753969-050151", cx=303.5, cy=704.5, w=599.0, h=36.0),
    ]
    ctx = extract_context(lines, qr_bbox=qr_bbox, source="ocr", target_vietqr=fake_qr)
    match, code, *_ = fuzzy_match_and_alert(fake_qr, ctx)

    assert code == AlertCode.CRITICAL_MISMATCH
    assert match.account_status == "mismatch"
    checks = {c.field: c for c in match.checks}
    assert checks["account"].context_value == "NP82..."


# ─── Kiểm chứng tổng quát hóa (Whitelist + Độ tin cậy OCR + Đa standee Voronoi) ──
def test_unknown_labels_and_unseen_shop_names_never_leak_without_blacklist():
    """Các nhãn & tên quán hoàn toàn mới chưa từng có trong blacklist (bệnh viện, vận đơn, thẻ hội viên, mã vạch EAN-13)."""
    v_qr = parse_vietqr(make_vietqr("970418", "21510001234567"))  # BIDV
    qr_bbox = (200, 300, 180, 180)
    lines = [
        TextLine("PHỞ GIA TRUYỀN HÀ NỘI", cx=290, cy=180, w=280, h=24),
        TextLine("Mã bệnh nhân: 88291044", cx=290, cy=220, w=200, h=18),
        TextLine("Mã vận đơn: 9948172635", cx=290, cy=250, w=200, h=18),
        TextLine("8934567890123", cx=290, cy=520, w=160, h=18),  # Mã vạch sản phẩm VN EAN-13
        TextLine("27112026", cx=290, cy=550, w=110, h=18),       # Ngày tháng DDMMYYYY
        TextLine("BIDV", cx=290, cy=280, w=80, h=18),
    ]
    ctx = extract_context(lines, qr_bbox=qr_bbox, source="ocr", target_vietqr=v_qr)
    match, code, *_ = fuzzy_match_and_alert(v_qr, ctx)

    assert code == AlertCode.INSUFFICIENT_CONTEXT
    assert match.bank_status == "match"
    assert ctx.account_name is None
    assert all(a.source not in ("keyword", "standee_adjacent") for a in ctx.account_candidates)


def test_bank_app_suffix_masked_account_honest_and_catches_tamper():
    """Ảnh chụp màn hình app ngân hàng chỉ hiện 4 số cuối '****4567': khớp đuôi -> INSUFFICIENT, lệch đuôi -> CRITICAL."""
    qr_ok = parse_vietqr(make_vietqr("970422", "0388004567"))
    qr_bad = parse_vietqr(make_vietqr("970422", "0388009999"))
    qr_bbox = (100, 100, 200, 200)
    lines = [
        TextLine("MBBank", cx=200, cy=70, w=100, h=20),
        TextLine("****4567", cx=200, cy=330, w=110, h=20),
        TextLine("NGUYEN MINH KHOA", cx=200, cy=360, w=180, h=20),
    ]
    ctx_ok = extract_context(lines, qr_bbox=qr_bbox, source="ocr", target_vietqr=qr_ok)
    match_ok, code_ok, *_ = fuzzy_match_and_alert(qr_ok, ctx_ok)
    assert code_ok == AlertCode.INSUFFICIENT_CONTEXT
    assert match_ok.account_source == "masked_ref"

    ctx_bad = extract_context(lines, qr_bbox=qr_bbox, source="ocr", target_vietqr=qr_bad)
    match_bad, code_bad, *_ = fuzzy_match_and_alert(qr_bad, ctx_bad)
    assert code_bad == AlertCode.CRITICAL_MISMATCH
    assert match_bad.account_status == "mismatch"


def test_blurry_low_confidence_ocr_never_triggers_false_critical():
    """Chữ OCR mờ nhòe độ tin cậy thấp (conf=0.55) không được phép kích hoạt báo động đỏ giả."""
    v_qr = parse_vietqr(make_vietqr("970407", "1903456789"))
    qr_bbox = (100, 100, 200, 200)
    lines = [
        TextLine("Techcombank", conf=0.95, cx=200, cy=70, w=140, h=20),
        TextLine("8888999900", conf=0.55, cx=200, cy=330, w=130, h=18),
    ]
    ctx = extract_context(lines, qr_bbox=qr_bbox, source="ocr", target_vietqr=v_qr)
    _, code, *_ = fuzzy_match_and_alert(v_qr, ctx)
    assert code == AlertCode.INSUFFICIENT_CONTEXT


def test_two_side_by_side_standees_isolated_by_voronoi_ownership():
    """Hai standee VCB và TCB đặt cạnh nhau trên cùng quầy thu ngân không bao giờ nhiễm chéo sang nhau."""
    qr_left = parse_vietqr(make_vietqr("970436", "0123456789"))
    qr_right = parse_vietqr(make_vietqr("970407", "1903678901"))
    bbox_left = (80, 150, 160, 160)
    bbox_right = (420, 150, 160, 160)
    lines = [
        # Standee trái (VCB)
        TextLine("Vietcombank", cx=160, cy=120, w=120, h=18),
        TextLine("NGUYEN VAN AN", cx=160, cy=340, w=140, h=18),
        TextLine("0123456789", cx=160, cy=365, w=120, h=18),
        # Standee phải (TCB)
        TextLine("Techcombank", cx=500, cy=120, w=120, h=18),
        TextLine("TRAN THI BINH", cx=500, cy=340, w=140, h=18),
        TextLine("1903678901", cx=500, cy=365, w=120, h=18),
    ]
    ctx_l = extract_context(lines, qr_bbox=bbox_left, source="ocr", target_vietqr=qr_left, other_qr_bboxes=[bbox_right])
    m_l, code_l, *_ = fuzzy_match_and_alert(qr_left, ctx_l)
    assert code_l == AlertCode.CONTEXT_CONSISTENT
    assert m_l.bank_status == "match"
    assert ctx_l.account_name == "NGUYEN VAN AN"

    ctx_r = extract_context(lines, qr_bbox=bbox_right, source="ocr", target_vietqr=qr_right, other_qr_bboxes=[bbox_left])
    m_r, code_r, *_ = fuzzy_match_and_alert(qr_right, ctx_r)
    assert code_r == AlertCode.CONTEXT_CONSISTENT
    assert m_r.bank_status == "match"
    assert ctx_r.account_name == "TRAN THI BINH"



