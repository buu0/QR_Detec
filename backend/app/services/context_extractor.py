"""
Context Extractor — bóc tách thông tin thanh toán từ VĂN BẢN NGỮ CẢNH quanh mã QR.

Ngữ cảnh có thể là: hoá đơn, standee/bảng QR tại quầy, poster quyên góp,
ảnh chụp màn hình app/tin nhắn, menu, bao bì... — KHÔNG chỉ là hoá đơn.

Module thuần Python (không phụ thuộc PaddleOCR/OpenCV) để dễ unit test.
Đầu vào là danh sách dòng văn bản (từ OCR hoặc từ text layer của PDF),
mỗi dòng có thể kèm toạ độ tâm để tính khoảng cách tới mã QR.
"""
import math
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from unidecode import unidecode

from app.models.schemas import AccountCandidate, NameCandidate, OCRData
from app.services.amount_parser import find_amounts
from app.services.bank_registry import KNOWN_BINS, bank_display_name, find_bank_ids, normalize


@dataclass
class TextLine:
    text: str
    conf: float = 1.0
    cx: Optional[float] = None     # toạ độ tâm (pixel, cùng hệ toạ độ với bbox QR)
    cy: Optional[float] = None
    w: Optional[float] = None      # chiều rộng hộp chữ
    h: Optional[float] = None      # chiều cao hộp chữ
    relative_pos: Optional[str] = None  # above, below, left, right, inside


# ─── Sửa nhầm lẫn ký tự OCR tiếng Việt & số ────────────────────────────────
_OCR_CHAR_TO_DIGIT = {
    "O": "0", "o": "0", "D": "0", "Q": "0",
    "I": "1", "l": "1", "|": "1", "!": "1",
    "Z": "2", "z": "2",
    "S": "5", "s": "5",
    "B": "8",
    "g": "9", "q": "9",
}


def clean_ocr_digits(raw: str) -> str:
    """Chuyển các ký tự OCR dễ nhầm thành chữ số trong bối cảnh chuỗi số"""
    res = []
    for ch in raw:
        if ch.isdigit():
            res.append(ch)
        elif ch in _OCR_CHAR_TO_DIGIT:
            res.append(_OCR_CHAR_TO_DIGIT[ch])
    return "".join(res)


# Token có thể là số tài khoản bị OCR đọc nhầm: chỉ gồm chữ số + ký tự dễ nhầm, cho phép
# 1 dấu cách / chấm / gạch giữa các nhóm. Sửa lỗi OCR ở mức TOKEN (không phải cả dòng) để
# chữ trong nhãn ("STK" -> "5..") không bị ghép vào số và ký tự nhầm ở đầu ("O123...") được giữ.
_OCR_NUMERIC_TOKEN = re.compile(
    r"[0-9" + re.escape("".join(_OCR_CHAR_TO_DIGIT)) + r"]+"
    r"(?:[ .\-][0-9" + re.escape("".join(_OCR_CHAR_TO_DIGIT)) + r"]+)*"
)
_OCR_MIN_DIGIT_RATIO = 0.60


def ocr_numeric_tokens(text: str) -> List[str]:
    """Các chuỗi số đã sửa lỗi OCR (6–19 ký tự) từ những token có tỉ lệ chữ số >= 0.60."""
    out: List[str] = []
    for m in _OCR_NUMERIC_TOKEN.finditer(text or ""):
        compact = re.sub(r"[ .\-]", "", m.group(0))
        if not compact:
            continue
        digit_ratio = sum(c.isdigit() for c in compact) / len(compact)
        if digit_ratio < _OCR_MIN_DIGIT_RATIO:
            continue
        cleaned = clean_ocr_digits(compact)
        if 6 <= len(cleaned) <= 19:
            out.append(cleaned)
    return out


# ─── Từ khoá (đã chuẩn hoá: không dấu, chữ thường) ─────────────────────────
_ACCOUNT_KW = re.compile(
    r"\b(stk|so tk|so tai khoan|tai khoan|tk|account|acc|a c|acct|so the|card no|account no)(?=\b|\d)"
)
_WIFI_PASS_KW = re.compile(
    r"(?:^|\b)(wifi|wi\s*-\s*fi|pass(?:word|code)?|pwd|mat\s*khau|mk)(?:\s*[:=\-]|(?=\d|\b))"
)
_REF_ACC_KW = re.compile(
    r"(tham\s*chieu|tai\s*khoan\s*tham|taikhoantham|taikhoanthom|reference\s*acc|tk\s*tham)"
)
_PHONE_KW = re.compile(
    r"\b(hotline|tel|dien thoai|sdt|s d t|dt|zalo|lien he|lh|phone|mobile|fax|cskh|dat ban|giao hang|ship|call)(?=\b|\d)"
)
_ID_KW = re.compile(
    r"\b(mst|ma so thue|tax|so hd|hoa don so|ma hd|invoice|ma don|order|ma gd|ma giao dich|"
    r"cccd|cmnd|ma kh|ma khach hang|so seri|serial|ky hieu|mau so|so ban|ban so|bill|ref|trace|pos|tid)(?=\b|\d)"
)
_NAME_KW = re.compile(
    r"\b(chu tk|chu tai khoan|ten tk|ten tai khoan|ten chu tk|ten nguoi nhan|nguoi nhan|"
    r"nguoi thu huong|don vi thu huong|thu huong|beneficiary|account name|acc name|ctk)\b"
)
_INVOICE_KW = re.compile(
    r"\b(tong tien|tong cong|thanh tien|tam tinh|hoa don|vat|don gia|so luong|bill|receipt|"
    r"total|subtotal|phai tra|can thanh toan|tien hang|phieu thanh toan)(?=\b|\d)"
)
_TOTAL_AMOUNT_KW = re.compile(
    r"\b(tong tien|tong cong|thanh tien|tong thanh toan|can thanh toan|phai tra|so tien|so tien thanh toan|thanh toan|payable|amount|total|grand total)(?=\b|\d)"
)
_LINE_ITEM_KW = re.compile(
    r"\b(don gia|so luong|tam tinh|tien hang|gia|price|item|sl)(?=\b|\d)"
)
_DONATION_KW = re.compile(r"\b(ung ho|quyen gop|tu thien|donate|cuu tro|gay quy|chung tay|mat tran to quoc)\b")
_PAYMENT_ANCHOR_KW = re.compile(
    r"\b(thanh toan|chuyen khoan|thong tin thanh toan|thong tin chuyen khoan|payment|transfer|qr payment|pay to|quy khach chuyen khoan)\b"
)


# Nhãn tên đứng ĐẦU dòng, chịu được lỗi OCR dính chữ / mất khoảng trắng / mất dấu hai chấm
# (vd "CHU TKTRUNG TAM ANH NGU", "Chủ TK NGUYEN VAN A", "Tên tài khoản: ...").
_NAME_LABEL_PREFIX = re.compile(
    r"^\s*(ten ?chu ?tk|chu ?tai ?khoan|chu ?tk|ten ?tai ?khoan|ten ?tk|ten ?nguoi ?nhan|nguoi ?nhan|"
    r"nguoi ?thu ?huong|don ?vi ?thu ?huong|thu ?huong|beneficiary|account ?name|acc ?name|ctk)\s*[:\-.]?\s*"
)

# Cụm từ cho thấy một dòng IN HOA là tiêu đề / khẩu hiệu / nhãn chứ không phải tên chủ tài khoản.
# Chỉ áp dụng cho ứng viên KHÔNG có nhãn tên (dòng có nhãn "Chủ TK:" luôn được tin).
_NON_NAME_PHRASE = re.compile(
    r"\b(hoa don|thanh toan|chuyen khoan|quet ma|ma qr|vietqr|napas|tong tien|tong cong|so tien|"
    r"ung ho|quyen gop|tu thien|chung tay|cuu tro|dong bao|lu lut|mien trung|cam on|xin cam on|"
    r"thong bao|thong tin|huong dan|dich vu|phieu thu|phieu chi|bien lai|hoc phi|khoa hoc|"
    r"ve thang|phi gui|bai giu xe|giu xe|menu|thuc don|khuyen mai|giam gia|uu dai|mien phi|"
    r"ngan hang|so tai khoan|chu tai khoan|dia chi|hotline|lien he|website|scan|thank you|"
    r"wifi|wi fi|pass|password|mat khau|tham chieu|vui long|de thanh toan|quet de|"
    r"bac xiu|ca phe|cafe|coffee|cold brew|tra sua|tra dao|bun moc|bun bo|bun cha|pho bo|"
    r"com tam|banh mi|dac biet|khoanh|sinh to|do uong|mon an|quan an|nha hang|khach san|"
    r"chi nhanh|phong giao dich|smartpos)\b"
)

# Dòng chữ IN HOA hoặc từ khoá thường gặp trên standee/hoá đơn nhưng KHÔNG phải tên người
_UPPER_STOPWORDS = {
    "HOA DON", "TONG TIEN", "TONG CONG", "THANH TOAN", "CHUYEN KHOAN", "QUET MA", "QUET MA QR",
    "VIETQR", "NAPAS", "NAPAS 247", "SCAN", "SCAN ME", "QR CODE", "MA QR", "XIN CAM ON",
    "CAM ON QUY KHACH", "THANK YOU", "NGAN HANG", "SO TAI KHOAN", "CHU TAI KHOAN", "MENU",
    "TONG", "TIEN MAT", "DIA CHI", "HOTLINE", "VND", "VNPAY", "VNPAY QR", "SHOPEEPAY",
    "QUET MA THANH TOAN", "CHUYEN KHOAN NHANH", "MIEN PHI", "QUAY THU NGAN", "THANH TOAN QR",
    "TRA TIEN", "NHAN TIEN", "MOI QUET MA", "STK", "SO TK", "VIETOR",
}

# Họ phổ biến tại Việt Nam (không dấu, IN HOA) để phân biệt tên người thật với tên quán/món ăn
# và khôi phục dấu cách khi OCR dính chữ (vd "TRANTHITHANHLOAN" -> "TRAN THI THANH LOAN")
_VN_SURNAMES = {
    "NGUYEN", "TRAN", "LE", "PHAM", "HOANG", "HUYNH", "PHAN", "VU", "VO", "DANG",
    "BUI", "DO", "DOAN", "HO", "NGO", "DUONG", "LY", "TRUONG", "DINH", "TRINH",
    "MAI", "CAO", "LUONG", "TA", "CHU", "HA", "DAO", "LAM", "PHUNG", "QUACH",
    "TON", "THAI", "NGHIEM", "MAC", "KHUAT", "CHAU", "TANG", "DIEP", "QUAN", "LA",
    "TRIEU", "DAM", "NHU", "TO", "BACH", "AU", "VUONG", "TONG", "NONG", "GIANG",
    "LO", "VI", "MA", "KHONG", "CHUONG", "HUA", "THACH", "KIM", "SON", "DANH",
    "TIEU", "VAN", "PHUONG", "LUU", "KIEN", "DU", "THIEU", "HONG", "KHUC", "LIEU",
    "KIEU", "PHU", "TIEN", "HAN", "BAO", "KHA", "QUANG", "TRAC", "NGUY",
}
_VN_COMMON_NAME_SYLLABLES = _VN_SURNAMES | {
    "THI", "VAN", "MINH", "THANH", "QUOC", "ANH", "DUC", "HUU", "NGOC", "THU",
    "GIA", "CONG", "XUAN", "TUAN", "HAI", "NAM", "LINH", "LOAN", "DIEU", "HOA",
    "LAN", "HUONG", "TRANG", "THAO", "NHUNG", "VY", "NHI", "TRUNG", "DUNG", "HUNG",
    "TUNG", "LONG", "KHANH", "PHUC", "PHAT", "DAT", "HIEU", "KHOA", "HUY", "CUONG",
    "THANG", "VIET", "TAI", "TRONG", "THIEN", "MANH", "DUY", "CHI", "BICH", "CAM",
    "MY", "TUYET", "OANH", "YEN", "HANH", "HIEN", "TAM", "BINH", "AN", "PHONG",
    "QUY", "NGHIA", "QUYEN", "SUONG", "TU", "LOC", "TOAN", "DIEM", "TRUC", "QUYNH",
    "THUY", "KHANG", "TIN", "NHAT", "VINH", "DONG", "TAN", "SANG", "THINH", "PHUOC",
    "NHAN", "KHOI", "HAO", "HOAI", "NGA", "NGAN", "LIEN", "HANG", "TRAM", "NGUYET",
    "UOC", "CHINH", "TIEN", "CU", "BA", "SY", "DAC", "KHOI", "LUAT", "TRINH",
}
_VN_CORP_PREFIXES = (
    "CONG TY", "CTY", "HKD", "HO KINH DOANH", "TRUNG TAM", "TRUONG ",
    "BENH VIEN", "QUY ", "HIEP HOI", "DOANH NGHIEP", "HOP TAC XA", "HTX",
)
# Âm tiết tiếng Việt không dấu hợp lệ theo ngữ âm chuẩn
_VN_SYLLABLE_RE = re.compile(
    r"^(?:NGH|NG|NH|CH|GH|GI|KH|PH|QU|TH|TR|[BCDGHKLMNPQRSTVX])?"
    r"(?:UYE|UYA|UOI|UOU|IEU|YEU|OAI|OAY|OAO|OEO|UAI|UAY|A[IUYO]|E[O]|I[AEU]|O[AEIO]|U[AEIOY]|Y[AE]|A|E|I|O|U|Y)"
    r"(?:NH|NG|CH|[CMNPT])?$"
)

# Chuỗi số có thể ngăn cách bằng 1 dấu cách / chấm / gạch / phẩy giữa các nhóm
_NUM_SEQ = re.compile(r"\d(?:\d|[ .,\-](?=\d))*")
_ALNUM_ACC_RE = re.compile(r"\b[A-Z0-9]{8,25}\b")
_MASKED_ACC_RE = re.compile(
    r"\b([A-Z0-9]{3,10})\s*(?:\.{2,}|\*{2,}|•{2,}|x{3,})\s*([A-Z0-9]{2,8})\b",
    re.IGNORECASE,
)
_MASKED_SUFFIX_RE = re.compile(
    r"(?:\*{3,}|•{3,}|x{3,}|\.{3,})\s*([A-Z0-9]{3,8})\b",
    re.IGNORECASE,
)
_MASKED_PREFIX_RE = re.compile(
    r"\b([A-Z0-9]{3,10})\s*(?:\*{3,}|•{3,}|x{3,})(?!\w)",
    re.IGNORECASE,
)
_MC_REF_RE = re.compile(
    r"\bMC\s*(?:VCB|TCB|MB|BIDV|ACB|VPB|VTB|STB|TPB|VIB|HDB|SHB|MSB|OCB)?\s*([A-Z]{1,4}\d{2,8}[A-Z0-9]{0,6})\b",
    re.IGNORECASE,
)
_DATE = re.compile(r"\b\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4}\b")
_TIME = re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?\b")
_CURRENCY_BEFORE = re.compile(r"(vnd|vnđ|₫|tong|total|gia|price)\s*[:=]?\s*$", re.IGNORECASE)
_NON_ACC_UNIT_AFTER = re.compile(r"^\s*(?:k|đ|d|vnd|vnđ|₫|kg|g|mg|ml|l|cm|mm|m|%|h|gio|phut|ngay)\b", re.IGNORECASE)
_PHONE = re.compile(r"^(?:(?:0|84)(?:3|5|7|8|9)\d{8}|02\d{8,9}|1[89]00\d{4,6})$")
_UNLABELED_MIN_CONF = 0.72

_SOURCE_RANK = {
    "keyword": 0,
    "standee_matched": 0,
    "standee_adjacent": 1,
    "standee_near": 1,
    "masked_ref": 2,
    "phone": 3,
    "bare": 4,
    "other": 5,
}


# ─── Tiện ích ─────────────────────────────────────────────────────────────
def _distance(line: TextLine, qr_bbox: Optional[Sequence[float]]) -> Optional[float]:
    """Khoảng cách từ tâm dòng chữ tới tâm QR, chia cho kích thước QR."""
    if qr_bbox is None or line.cx is None or line.cy is None:
        return None
    x, y, w, h = qr_bbox
    size = max(w, h, 1)
    return round(math.hypot(line.cx - (x + w / 2), line.cy - (y + h / 2)) / size, 2)


def _parse_amount(raw: str) -> Optional[int]:
    digits = re.sub(r"\D", "", raw)
    return int(digits) if digits and len(digits) <= 13 else None


def _is_tight_standee(
    line: TextLine,
    dist: Optional[float],
    qr_bbox: Optional[Sequence[float]],
    max_dist: float = 1.35,
    reject_wide_banner: bool = False,
) -> bool:
    """True chỉ khi dòng chữ thực sự nằm sát thẻ/standee QR và thẳng hàng với mã QR.
    Tránh gán nhãn `standee_adjacent` bừa bãi cho menu bên cạnh, biển quảng cáo hoặc hotline xa QR."""
    if dist is not None and qr_bbox is not None and len(qr_bbox) == 4:
        qx, qy, qw, qh = qr_bbox
        if reject_wide_banner and line.w is not None and qw > 0 and line.w > qw * 2.8:
            return False
        qr_cx = qx + qw / 2.0
        qr_cy = qy + qh / 2.0
        h_aligned = line.cx is not None and abs(line.cx - qr_cx) <= max(qw * 1.10, 150.0)
        v_aligned = line.cy is not None and abs(line.cy - qr_cy) <= max(qh * 0.80, 95.0)
        return dist <= max_dist and (h_aligned or v_aligned)
    if dist is not None:
        return dist <= max_dist
    return getattr(line, "relative_pos", None) in ("above", "below", "left", "right")


def _is_calendar_date(num: str) -> bool:
    """Nhận diện chuỗi 8 chữ số dạng ngày tháng YYYYMMDD hoặc DDMMYYYY (vd 20251003, 27112026)."""
    if len(num) != 8 or not num.isdigit():
        return False
    y1, m1, d1 = int(num[:4]), int(num[4:6]), int(num[6:8])
    if 1990 <= y1 <= 2039 and 1 <= m1 <= 12 and 1 <= d1 <= 31:
        return True
    d2, m2, y2 = int(num[:2]), int(num[2:4]), int(num[4:8])
    if 1990 <= y2 <= 2039 and 1 <= m2 <= 12 and 1 <= d2 <= 31:
        return True
    return False


def _is_ean13_vn_barcode(num: str) -> bool:
    """Mã vạch sản phẩm Việt Nam chuẩn GS1 EAN-13 (đầu 893, đúng 13 chữ số)."""
    return len(num) == 13 and num.isdigit() and num.startswith("893")


def _is_allowed_unlabeled_prefix(before_text: str) -> bool:
    """Nguyên tắc WHITELIST tiền tố trước dãy số không có nhãn STK:
    Chỉ cho phép khi phía trước dãy số là:
    - Rỗng / ký hiệu chấm câu / 1 ký tự dễ nhầm OCR (vd 'O' trong 'O388123456')
    - Hoặc CHỈ chứa tên ngân hàng đã biết / neo thanh toán ('chuyen khoan', 'thanh toan').
    Mọi nhãn lạ bất kỳ ('Pass:', 'Mã đơn:', 'Số phiếu:', 'Mã bệnh nhân:', 'Bàn:', 'Code:', 'Zalo:'...)
    đều bị TỪ CHỐI tự động mà không cần liệt kê hết vào blacklist!"""
    s = (before_text or "").strip()
    if not s:
        return True
    # 1 ký tự OCR dính đầu dãy số (vd 'O' trước '388123456')
    if len(s) == 1 and (not s.isalpha() or s in _OCR_CHAR_TO_DIGIT):
        return True
    norm_b = normalize(re.sub(r"[-–—/|:.=#•·]+", " ", s))
    if not norm_b:
        return True
    if _ACCOUNT_KW.search(norm_b) or _PAYMENT_ANCHOR_KW.search(norm_b):
        return True
    # Nếu tiền tố có tên ngân hàng và phần còn lại hầu như không có chữ lạ → hợp lệ (vd "Techcombank 1903...")
    if find_bank_ids(norm_b):
        rem = norm_b
        for kw in ("ngan hang", "bank", "vietcombank", "vcb", "techcombank", "tcb", "mbbank", "mb",
                   "bidv", "vietinbank", "agribank", "vpbank", "tpbank", "acb", "vib", "sacombank",
                   "hdbank", "shb", "msb", "ocb", "eximbank", "seabank", "abbank", "lpbank", "lienviet"):
            rem = re.sub(rf"\b{kw}\b", " ", rem)
        rem = re.sub(r"\s+", " ", rem).strip()
        if not rem:
            return True
    return False


def _alnum_ocr_matches(token: str, target_raw: str) -> bool:
    """So khớp mã tài khoản chữ-số (vd MS00P00000000795006, NP82501634576235VCB),
    chỉ cho phép nhầm ký tự OCR kinh điển (O↔0, I/L↔1) tại các vị trí chữ số."""
    a, b = token.upper(), target_raw.upper()
    if a == b:
        return True
    if len(a) != len(b):
        return False
    for ca, cb in zip(a, b):
        if ca == cb:
            continue
        if cb.isdigit() and _OCR_CHAR_TO_DIGIT.get(ca) == cb:
            continue
        return False
    return True


def _is_wifi_or_pass_line(norm: str) -> bool:
    return bool(_WIFI_PASS_KW.search(norm)) or norm.startswith("wifi") or norm.startswith("pass")


# ─── Số tài khoản & số tiền ───────────────────────────────────────────────
def _extract_numbers(
    line: TextLine,
    prev_norm: str,
    dist: Optional[float],
    target_acc: Optional[str] = None,
    target_acc_raw: Optional[str] = None,
    qr_bbox: Optional[Sequence[float]] = None,
    next_norm: str = "",
) -> Tuple[List[AccountCandidate], List[int]]:
    text = _TIME.sub(" ", _DATE.sub(" ", line.text))
    norm = normalize(line.text)
    letters_in_line = re.sub(r"[^a-z]", "", norm)

    # Nhãn STK ở dòng trước chỉ được "thừa kế" khi dòng đó là nhãn trơn (chưa có số nào đủ dài),
    # vd "Số tài khoản:" → dòng sau là số. Nếu dòng trước đã là "STK: 1903..." thì dòng sau
    # (hotline, mã đơn...) không được coi là STK có nhãn.
    prev_has_number = any(
        len(re.sub(r"\D", "", m.group(0))) >= 6 for m in _NUM_SEQ.finditer(prev_norm)
    )
    has_acc_kw = bool(_ACCOUNT_KW.search(norm)) or (
        bool(_ACCOUNT_KW.search(prev_norm)) and len(letters_in_line) <= 3 and not prev_has_number
    )
    has_phone_kw = bool(_PHONE_KW.search(norm)) or (
        bool(_PHONE_KW.search(prev_norm)) and len(letters_in_line) <= 3 and not prev_has_number
    )
    has_id_kw = bool(_ID_KW.search(norm))
    is_wifi_pass = _is_wifi_or_pass_line(norm) and not has_acc_kw
    is_ref_context = bool(_REF_ACC_KW.search(norm)) or bool(_REF_ACC_KW.search(next_norm))
    tight_standee = _is_tight_standee(line, dist, qr_bbox, reject_wide_banner=True)
    conf_ok = (line.conf is None) or (line.conf >= _UNLABELED_MIN_CONF)

    accounts: List[AccountCandidate] = []
    money = find_amounts(text)
    amounts: List[int] = [a.value for a in money]

    # Dòng Wi-Fi / mật khẩu Wi-Fi (vd "Pass: 68686868", "Wifi: Bún Mọc 35") KHÔNG bao giờ là STK
    if is_wifi_pass:
        return accounts, amounts

    target_raw_upper = re.sub(r"\s+", "", target_acc_raw or "").upper() or None
    target_has_alpha = bool(target_raw_upper and re.search(r"[A-Z]", target_raw_upper))

    # 1. Hỗ trợ tài khoản định danh / tài khoản ảo thương nhân dạng chữ-số (MS00P..., NP82...VCB, VQRQ..., LOCP...)
    matched_on_line = False
    alnum_spans: List[Tuple[int, int]] = []
    upper_text = unidecode(text).upper()
    for am in _ALNUM_ACC_RE.finditer(upper_text):
        tok = am.group(0)
        has_letter = any(c.isalpha() for c in tok)
        n_digits = sum(c.isdigit() for c in tok)
        if not (has_letter and n_digits >= 5):
            continue
        before_alnum = text[:am.start()]
        if target_has_alpha and target_raw_upper and _alnum_ocr_matches(tok, target_raw_upper):
            matched_on_line = True
            alnum_spans.append((am.start(), am.end()))
            accounts.append(
                AccountCandidate(
                    number=target_raw_upper,
                    source="keyword" if has_acc_kw else "standee_matched",
                    distance=dist,
                )
            )
        elif (
            (has_acc_kw or (tight_standee and conf_ok and _is_allowed_unlabeled_prefix(before_alnum)))
            and not has_phone_kw
            and not has_id_kw
        ):
            alnum_spans.append((am.start(), am.end()))
            accounts.append(
                AccountCandidate(
                    number=tok,
                    source="keyword" if has_acc_kw else "standee_adjacent",
                    distance=dist,
                )
            )

    # 2. Nhận diện tài khoản tham chiếu bị che một phần trên MỌI ngân hàng / ảnh chụp app:
    #    - Dạng 2 đầu: "NP82...5VCB", "1903***5678"
    #    - Dạng che đầu (chỉ hiện đuôi): "****5678", "••••1234"
    #    - Dạng che đuôi / tiền tố thương nhân: "1903****", "MC VCB NP82", "MCVCBNP82"
    if not matched_on_line and (has_acc_kw or (tight_standee and conf_ok) or is_ref_context) and not has_phone_kw and not has_id_kw:
        masked_found = False
        for mm in _MASKED_ACC_RE.finditer(upper_text):
            pref, suff = mm.group(1).upper(), mm.group(2).upper()
            if sum(c.isdigit() for c in pref + suff) >= 2:
                masked_found = True
                accounts.append(AccountCandidate(number=f"{pref}...{suff}", source="masked_ref", distance=dist))
        if not masked_found:
            for ms in _MASKED_SUFFIX_RE.finditer(upper_text):
                suff = ms.group(1).upper()
                if sum(c.isdigit() for c in suff) >= 3:
                    masked_found = True
                    accounts.append(AccountCandidate(number=f"...{suff}", source="masked_ref", distance=dist))
        if not masked_found:
            for mp in _MASKED_PREFIX_RE.finditer(upper_text):
                pref = mp.group(1).upper()
                if sum(c.isdigit() for c in pref) >= 3:
                    masked_found = True
                    accounts.append(AccountCandidate(number=f"{pref}...", source="masked_ref", distance=dist))
        if not masked_found:
            for mc in _MC_REF_RE.finditer(upper_text):
                pref = mc.group(1).upper()
                if sum(c.isdigit() for c in pref) >= 2 and not any(
                    a.number == pref or pref in a.number for a in accounts
                ):
                    accounts.append(AccountCandidate(number=f"{pref}...", source="masked_ref", distance=dist))

    # 3. Kiểm tra trực tiếp target_acc dạng thuần số từ TLV trên dòng này (kể cả không có nhãn STK)
    if not matched_on_line and target_acc and not target_has_alpha:
        line_digits = re.sub(r"\D", "", line.text)
        if target_acc == line_digits or target_acc in ocr_numeric_tokens(line.text):
            matched_on_line = True
            accounts.append(
                AccountCandidate(
                    number=target_acc,
                    source="keyword" if has_acc_kw else "standee_matched",
                    distance=dist,
                )
            )

    for m in _NUM_SEQ.finditer(text):
        if any(m.start() < a.end and m.end() > a.start for a in money):
            continue
        # Đã trích xuất dưới dạng mã tài khoản chữ-số (vd MS00P00000000795006) → không cắt mảnh số con
        if any(m.start() >= s and m.end() <= e for s, e in alnum_spans):
            continue
        raw = m.group(0).strip(" .,-")
        before = text[:m.start()]
        after = text[m.end():]

        if _CURRENCY_BEFORE.search(before):
            amt = _parse_amount(raw)
            if amt:
                amounts.append(amt)
            continue

        # Bỏ qua dãy số đi kèm đơn vị đo/giá không phải STK (vd "150000đ", "500ml", "35k")
        if not has_acc_kw and _NON_ACC_UNIT_AFTER.match(after):
            continue

        prefix_allowed_unlabeled = _is_allowed_unlabeled_prefix(before)

        # Không gộp 2 số điện thoại / 2 số dài riêng biệt nối nhau qua dấu '-' (vd "0964753969-050151",
        # "0964 753 969 - 0366 881 651") thành một chuỗi 16 chữ số giả.
        dash_parts = [re.sub(r"[ .,\-]", "", p) for p in raw.split("-") if p.strip()]
        is_split_dash_pair = (
            len(dash_parts) >= 2
            and (
                any(_PHONE.match(p) for p in dash_parts)
                or sum(len(p) >= 6 for p in dash_parts) >= 2
            )
        )
        is_phone_pair = is_split_dash_pair and any(_PHONE.match(p) for p in dash_parts)

        options: List[str] = []
        if is_split_dash_pair:
            for p in dash_parts:
                if 6 <= len(p) <= 19:
                    options.append(p)
                p_cleaned = clean_ocr_digits(p)
                if p_cleaned != p and 6 <= len(p_cleaned) <= 19:
                    options.append(p_cleaned)
        else:
            tokens = [t for t in re.split(r"[ .,\-]", raw) if t]
            joined = "".join(tokens)
            joined_cleaned = clean_ocr_digits(joined)

            if 6 <= len(joined) <= 19:
                options.append(joined)
            if joined_cleaned != joined and 6 <= len(joined_cleaned) <= 19:
                options.append(joined_cleaned)
            if len(tokens) > 1:
                for t in tokens:
                    if 6 <= len(t) <= 19 and t != joined:
                        options.append(t)
                        t_cleaned = clean_ocr_digits(t)
                        if t_cleaned != t and 6 <= len(t_cleaned) <= 19:
                            options.append(t_cleaned)

        for num in options:
            if len(num) == 6 and num in KNOWN_BINS:
                continue
            # Mảnh số của chính STK đã khớp (sau khi sửa lỗi OCR) trên cùng dòng, ví dụ
            # "O123456789" -> regex số chỉ thấy "123456789": không coi là STK cạnh tranh.
            if matched_on_line and target_acc and num != target_acc and num in target_acc:
                continue

            # Thứ tự ưu tiên phân loại nguồn theo kiến trúc WHITELIST + CỔNG ĐỘ TIN CẬY:
            # 1) Khớp trực tiếp STK của QR (kể cả STK dạng SĐT 09x)
            # 2) Có nhãn STK tường minh ("STK:", "Số tài khoản:")
            # 3) Nhãn hotline/SĐT, cặp SĐT nối bằng "-", hoặc định dạng SĐT không nhãn
            # 4) Nhãn mã số thuế/hoá đơn, ngày tháng (YYYYMMDD/DDMMYYYY), mã vạch EAN-13 (893...),
            #    HOẶC có nhãn tiền tố bất kỳ không thuộc whitelist STK (vd "Mã bệnh nhân:", "Số phiếu:", "Bàn:")
            # 5) Dòng số ĐỘC LẬP sát & thẳng hàng trực tiếp với mã QR, độ tin cậy OCR >= 0.72, dài >= 8 chữ số
            # 6) Số rời không nhãn ngoài điều kiện trên (không bao giờ tự kích hoạt CRITICAL_MISMATCH)
            is_exact_target = bool(target_acc and not target_has_alpha and num == target_acc)
            if is_exact_target:
                src = "keyword" if has_acc_kw else "standee_matched"
            elif has_acc_kw:
                src = "keyword"
            elif has_phone_kw or is_phone_pair or _PHONE.match(num):
                src = "phone"
            elif has_id_kw or _is_calendar_date(num) or _is_ean13_vn_barcode(num) or not prefix_allowed_unlabeled:
                src = "other"
            elif tight_standee and conf_ok and len(num) >= 8:
                src = "standee_adjacent"
            else:
                src = "bare"
            accounts.append(AccountCandidate(number=num, source=src, distance=dist))

    return accounts, amounts


# ─── Tên chủ tài khoản ────────────────────────────────────────────────────
def _fix_upper_vertical_bar_ocr(raw: str) -> str:
    """Trên phông không chân, chữ 'I' hoa và 'l' thường đều là một nét sổ thẳng.
    Khi OCR đọc một từ IN HOA (vd 'THỊ', 'BÌNH', 'MINH') nhưng giải mã 'I' thành 'l' thường
    ('THl', 'BlNH', 'MlNH'), việc gọi .upper() trực tiếp sẽ biến 'l' thành 'L' ('THL').
    Khôi phục 'l'/'|' đứng trong ngữ cảnh từ IN HOA về 'I' trước khi .upper()."""
    s = unidecode(raw or "")
    s = re.sub(r"(?<=[A-Z])[l|](?=[A-Z])", "I", s)
    s = re.sub(r"(?<=[A-Z]{2})[l|]\b", "I", s)
    s = re.sub(r"\b[l|](?=[A-Z]{2})", "I", s)
    return s


def _clean_name(raw: str) -> Optional[str]:
    fixed = _fix_upper_vertical_bar_ocr(raw)
    name = re.sub(r"[^A-Z ]", " ", fixed.upper())
    name = re.sub(r"\s+", " ", name).strip()
    words = name.split()
    if not (1 <= len(words) <= 7) or len(name) < 3:
        return None
    return name


def _segment_vn_syllables(token: str, require_surname_first: bool = False) -> Optional[List[str]]:
    """Tách chuỗi chữ IN HOA tiếng Việt bị OCR dính liền (vd 'TRANTHITHANHLOAN' -> ['TRAN','THI','THANH','LOAN'],
    'THIDIEU' -> ['THI','DIEU']) bằng quy hoạch động trên âm tiết tiếng Việt hợp lệ."""
    s = token.upper()
    n = len(s)
    if n < 4 or n > 32 or not s.isalpha():
        return None
    # dp[i] = (score, list_of_words) cho tiền tố s[:i]
    dp: List[Optional[Tuple[int, List[str]]]] = [None] * (n + 1)
    dp[0] = (0, [])
    for i in range(n):
        if dp[i] is None:
            continue
        base_score, base_words = dp[i]
        if len(base_words) >= 6:
            continue
        for j in range(i + 1, min(n, i + 7) + 1):
            w = s[i:j]
            if i == 0 and require_surname_first:
                if w not in _VN_SURNAMES:
                    continue
                gain = 18 + 4 * len(w)
            else:
                if len(w) == 1 and w not in ("A", "Y", "O", "U"):
                    continue
                if not _VN_SYLLABLE_RE.match(w):
                    continue
                gain = (12 if w in _VN_COMMON_NAME_SYLLABLES else 0) + 4 * len(w)
            cand_score = base_score + gain - 18  # tránh chẻ âm tiết hợp lệ như LOAN -> LO AN
            if dp[j] is None or cand_score > dp[j][0]:
                dp[j] = (cand_score, base_words + [w])
    if dp[n] is None:
        return None
    words = dp[n][1]
    if not (2 <= len(words) <= 6):
        return None
    # Đảm bảo ít nhất một nửa số từ là âm tiết tên Việt phổ biến (tránh tách bừa chuỗi rác như ERAHTATHA)
    common_hits = sum(1 for w in words if w in _VN_COMMON_NAME_SYLLABLES)
    if require_surname_first and common_hits < 2:
        return None
    if not require_surname_first and common_hits < max(1, len(words) - 1):
        return None
    return words


def _strip_leading_icon_noise(cleaned_upper: str) -> str:
    """Loại bỏ 1 ký tự nhiễu do OCR đọc nhầm icon hình người (👤) đứng sát họ Việt Nam
    (vd 'QDOAN THIDIEU' -> 'DOAN THIDIEU', '8NGUYEN VAN A' -> 'NGUYEN VAN A').
    Trong tiếng Việt, 'Q' chỉ đi với 'U', nên 'Q' + phụ âm chắc chắn là nhiễu icon."""
    words = cleaned_upper.split()
    if not words:
        return cleaned_upper
    first = words[0]
    if len(first) >= 4 and first not in _VN_SURNAMES:
        rest = first[1:]
        is_impossible_q = first[0] == "Q" and first[1] != "U"
        is_icon_glyph = first[0] in ("O", "Q") and rest in _VN_SURNAMES and len(rest) >= 3
        if (is_impossible_q and rest in _VN_SURNAMES) or is_icon_glyph:
            words[0] = rest
            return " ".join(words)
    return cleaned_upper


def _looks_like_vn_person_or_org(cleaned_upper: str) -> bool:
    words = cleaned_upper.split()
    if not words:
        return False
    if any(cleaned_upper.startswith(p) for p in _VN_CORP_PREFIXES):
        return True
    return len(words) >= 2 and words[0] in _VN_SURNAMES


_NAME_SOURCE_RANK = {"keyword": 0, "standee_adjacent": 1, "upper": 2}


def _is_non_name(cleaned: str) -> bool:
    """Tiêu đề / khẩu hiệu / nhãn in hoa (không phải tên chủ tài khoản)."""
    low = cleaned.lower()
    if cleaned in _UPPER_STOPWORDS or bool(_NON_NAME_PHRASE.search(low)):
        return True
    if low.startswith("wifi") or low.startswith("pass"):
        return True
    return False


def _extract_names(
    lines: List[TextLine],
    acc_anchor_idx: Optional[int] = None,
    target_name: Optional[str] = None,
    qr_bbox: Optional[Sequence[float]] = None,
) -> List[NameCandidate]:
    out: List[Tuple[int, NameCandidate]] = []
    seen = set()

    def add(name: Optional[str], src: str, priority_boost: int = 0):
        if not name or name in seen or name in _UPPER_STOPWORDS:
            return
        if src != "keyword" and _is_non_name(name):
            return
        seen.add(name)
        out.append((priority_boost, NameCandidate(name=name, source=src)))

    def next_line_name(i: int) -> Optional[str]:
        # Nhãn và giá trị bị OCR tách thành 2 dòng ("Chủ TK:" / "NGUYEN VAN A")
        if i + 1 < len(lines):
            nxt = lines[i + 1].text
            if not re.search(r"\d{3,}", nxt) and not _NAME_KW.search(normalize(nxt)):
                return _clean_name(nxt)
        return None

    for i, line in enumerate(lines):
        norm = normalize(line.text)
        ascii_line = unidecode(line.text)
        prefix_ascii = re.match(_NAME_LABEL_PREFIX.pattern, ascii_line, flags=re.IGNORECASE)
        prefix = _NAME_LABEL_PREFIX.match(norm)
        m = _NAME_KW.search(norm)
        if prefix_ascii or prefix or m:
            if ":" in line.text and line.text.split(":", 1)[1].strip():
                value = _clean_name(line.text.split(":", 1)[1])
            elif prefix_ascii:
                value = _clean_name(ascii_line[prefix_ascii.end():])
            elif prefix:
                value = _clean_name(norm[prefix.end():])
            else:
                value = _clean_name(norm[m.end():].strip(" :-."))
            add(value or next_line_name(i), "keyword", priority_boost=0)
            continue

        txt = line.text.strip()
        # Cổng độ tin cậy OCR cho dòng tên không nhãn (tránh lấy chữ mờ rác)
        if line.conf is not None and line.conf < _UNLABELED_MIN_CONF:
            continue
        # Bất kỳ dòng có dạng "<Nhãn bất kỳ>: <Giá trị>" mà không khớp _NAME_KW (như "Wifi:", "Đ/C:", "Quán:") → bỏ qua
        if ":" in txt:
            continue
        # Bỏ qua dòng Wi-Fi / mật khẩu / hotline / tên ngân hàng (kiểm tra trên chuỗi gốc trước khi xoá dấu '-')
        if _is_wifi_or_pass_line(norm) or _PHONE_KW.search(norm) or _ID_KW.search(norm) or _REF_ACC_KW.search(norm):
            continue
        bank_check_text = normalize(re.sub(r"[-–—/|:.]+", " ", txt))
        if find_bank_ids(bank_check_text):
            continue

        # Bỏ qua dòng chứa chữ số (trừ 1 chữ số đầu dòng do OCR nhầm icon người như "8DOAN THI DIEU")
        txt_no_lead_icon = re.sub(r"^[086@&*•·]\s*(?=[A-ZÀ-Ỹ])", "", txt)
        if re.search(r"\d", txt_no_lead_icon):
            continue

        letters_only = re.sub(r"[^A-Za-zÀ-ỹ\s]", " ", _fix_upper_vertical_bar_ocr(txt_no_lead_icon))
        letters_only = re.sub(r"\s+", " ", letters_only).strip()
        words_clean = letters_only.split()
        dist = getattr(line, "distance", None)
        is_near_anchor = acc_anchor_idx is not None and abs(i - acc_anchor_idx) <= 2
        is_near_qr = _is_tight_standee(line, dist, qr_bbox)
        src = "standee_adjacent" if (is_near_anchor or is_near_qr) else "upper"

        # Case A: Chuỗi IN HOA dính liền không dấu cách do PaddleOCR nuốt khoảng trắng (vd "TRANTHITHANHLOAN")
        if len(words_clean) == 1 and 8 <= len(letters_only) <= 32 and letters_only == letters_only.upper():
            tok = _strip_leading_icon_noise(letters_only)
            seg = _segment_vn_syllables(tok, require_surname_first=True)
            if seg:
                cleaned = " ".join(seg)
                if not find_bank_ids(normalize(cleaned)) and not _is_non_name(cleaned):
                    add(cleaned, src, priority_boost=0)
            continue

        # Case B: 2–6 từ, IN HOA hoặc Title Case — áp dụng WHITELIST nghiêm ngặt cho dòng không nhãn:
        # Chỉ nhận khi:
        #   (1) Đúng cấu trúc họ-tên người Việt hoặc tiền tố pháp nhân (_looks_like_vn_person_or_org), HOẶC
        #   (2) Khớp trực tiếp với tên trong QR Tag 59 (target_name) — hỗ trợ tên thương hiệu/nước ngoài.
        # Mọi tên quán ăn / món ăn / khẩu hiệu / địa chỉ không nhãn bất kỳ sẽ bị loại tự động!
        if 2 <= len(words_clean) <= 6 and 4 <= len(letters_only) <= 50:
            is_upper = letters_only == letters_only.upper()
            is_title = all(w[0].isupper() for w in words_clean if w and w[0].isalpha())

            if is_upper or is_title:
                cleaned = _clean_name(letters_only)
                if not cleaned:
                    continue
                if is_upper:
                    cleaned = _strip_leading_icon_noise(cleaned)
                    # Tách các từ bị OCR dính giữa tên (vd "DOAN THIDIEU" -> "DOAN THI DIEU")
                    cwords = cleaned.split()
                    if cwords and cwords[0] in _VN_SURNAMES:
                        expanded = [cwords[0]]
                        for w in cwords[1:]:
                            if len(w) >= 6 and w not in _VN_COMMON_NAME_SYLLABLES:
                                sub = _segment_vn_syllables(w, require_surname_first=False)
                                expanded.extend(sub if sub else [w])
                            else:
                                expanded.append(w)
                        cleaned = " ".join(expanded)

                is_vn_beneficiary = _looks_like_vn_person_or_org(cleaned)
                if is_vn_beneficiary and not any(cleaned.startswith(p) for p in _VN_CORP_PREFIXES):
                    # Với tên cá nhân không nhãn, mọi âm tiết (từ thứ 2 trở đi) phải là âm tiết Việt hợp lệ
                    # (1 chữ cái chỉ chấp nhận tên đơn hợp lệ như A, Y, O, U)
                    cwords_v = cleaned.split()
                    if not (2 <= len(cwords_v) <= 5) or not all(
                        (len(w) == 1 and w in ("A", "B", "C", "Y", "O", "U")) or bool(_VN_SYLLABLE_RE.match(w))
                        for w in cwords_v[1:]
                    ):
                        is_vn_beneficiary = False

                matches_qr_name = False
                if target_name and is_upper:
                    tn = _clean_name(target_name) or ""
                    if tn and (tn == cleaned or tn.replace(" ", "") == cleaned.replace(" ", "")):
                        matches_qr_name = True

                if not (is_vn_beneficiary or matches_qr_name):
                    continue

                if cleaned and not find_bank_ids(normalize(cleaned)) and not _is_non_name(cleaned):
                    boost = 0 if is_vn_beneficiary else 1
                    add(cleaned, src, priority_boost=boost)

    # Ưu tiên: nhãn tên > (cạnh STK/QR + đúng cấu trúc tên Việt) > cạnh STK/QR khác > chữ in hoa bất kỳ
    out.sort(key=lambda item: (_NAME_SOURCE_RANK.get(item[1].source, 3), item[0]))
    return [item[1] for item in out]


# ─── Loại ngữ cảnh ────────────────────────────────────────────────────────
def detect_context_type(
    norm_text: str, accounts: List[AccountCandidate], names: List[NameCandidate], bank_ids: List[str]
) -> str:
    if not norm_text.strip():
        return "empty"
    if _INVOICE_KW.search(norm_text):
        return "invoice"
    if _DONATION_KW.search(norm_text):
        return "donation"
    has_keyword_acc = any(a.source in ("keyword", "standee_matched") for a in accounts)
    has_keyword_name = any(n.source in ("keyword", "standee_adjacent") for n in names)
    if has_keyword_acc or has_keyword_name or (bank_ids and (accounts or names)):
        return "payment_info"
    return "general"


# ─── Phân cụm không gian & bóc tách khối bằng chứng thanh toán ───────────
def _cluster_lines(lines: List[TextLine], qr_bbox: Optional[Sequence[float]] = None) -> List[List[TextLine]]:
    """
    Nhóm các dòng chữ thành các khối không gian (Spatial Payment Blocks / evidence groups)
    dựa trên toạ độ không gian 2D hoặc quan hệ kế cận ngữ nghĩa.
    Đồng thời liên kết các dòng viền kề trực tiếp cùng mã QR (standee header & footer).
    """
    if not lines:
        return []

    has_coords = any(ln.cx is not None and ln.cy is not None for ln in lines)
    if not has_coords:
        blocks: List[List[TextLine]] = []
        cur_block: List[TextLine] = []
        for ln in lines:
            norm = normalize(ln.text)
            if cur_block and _ACCOUNT_KW.search(norm) and any(_ACCOUNT_KW.search(normalize(b.text)) for b in cur_block):
                blocks.append(cur_block)
                cur_block = [ln]
            else:
                cur_block.append(ln)
        if cur_block:
            blocks.append(cur_block)
        return blocks

    qr_cx = None
    qr_w = None
    if qr_bbox is not None and len(qr_bbox) == 4:
        qx, qy, qw, qh = qr_bbox
        qr_cx = qx + qw / 2.0
        qr_w = qw

    n = len(lines)
    adj: List[List[int]] = [[] for _ in range(n)]
    for i in range(n):
        l1 = lines[i]
        c1x = l1.cx if l1.cx is not None else 0.0
        c1y = l1.cy if l1.cy is not None else 0.0
        h1 = l1.h or 30.0
        w1 = l1.w or 150.0
        d1 = getattr(l1, "distance", None)

        for j in range(i + 1, n):
            l2 = lines[j]
            c2x = l2.cx if l2.cx is not None else 0.0
            c2y = l2.cy if l2.cy is not None else 0.0
            h2 = l2.h or 30.0
            w2 = l2.w or 150.0
            d2 = getattr(l2, "distance", None)

            dy = abs(c1y - c2y)
            dx = abs(c1x - c2x)
            max_dy = max(100.0, 2.5 * max(h1, h2))

            # 1. Kế cận không gian trực tiếp: dùng khoảng hở mép hộp thực khi OCR trả về chiều rộng (tránh gộp menu bên cạnh)
            if l1.w is not None and l2.w is not None:
                h_gap = max(0.0, dx - (l1.w + l2.w) / 2.0)
                same_row = dy <= max(h1, h2) * 0.9
                max_h_gap = max((qr_w or 150.0) * 0.55, 80.0) if same_row else max((qr_w or 160.0) * 0.40, 65.0)
                is_adjacent = dy <= max_dy and h_gap <= max_h_gap
            else:
                max_dx = max(350.0, 1.8 * max(w1, w2))
                is_adjacent = dy <= max_dy and dx <= max_dx

            # 2. Thành phần viền kề trực tiếp cùng mã QR trên standee (header & footer)
            is_qr_flanker = False
            if qr_cx is not None and qr_w is not None and d1 is not None and d2 is not None:
                if d1 <= 1.2 and d2 <= 1.2:
                    h_span = max(qr_w * 1.15, 160.0) if (l1.w is not None and l2.w is not None) else max(qr_w * 1.3, 250.0)
                    if abs(c1x - qr_cx) <= h_span and abs(c2x - qr_cx) <= h_span:
                        is_qr_flanker = True

            if is_adjacent or is_qr_flanker:
                adj[i].append(j)
                adj[j].append(i)

    visited = [False] * n
    blocks: List[List[TextLine]] = []
    for i in range(n):
        if not visited[i]:
            comp: List[TextLine] = []
            queue = [i]
            visited[i] = True
            while queue:
                curr = queue.pop(0)
                comp.append(lines[curr])
                for neighbor in adj[curr]:
                    if not visited[neighbor]:
                        visited[neighbor] = True
                        queue.append(neighbor)
            comp.sort(key=lambda ln: (ln.cy if ln.cy is not None else 0.0, ln.cx if ln.cx is not None else 0.0))
            blocks.append(comp)

    return blocks



def _extract_block_evidence(
    block_lines: List[TextLine],
    qr_bbox: Optional[Sequence[float]] = None,
    target_acc: Optional[str] = None,
    target_acc_raw: Optional[str] = None,
    target_name: Optional[str] = None,
) -> dict:
    """
    Trích xuất bằng chứng thanh toán cho một khối không gian (Spatial Payment Block):
    - Nhận diện neo thanh toán: Số tài khoản (cùng dòng hoặc dòng kế cận theo phương dọc),
      Tên người nhận (nhãn hoặc in hoa), Ngân hàng, Số tiền (tổng tiền vs đơn giá).
    - Tính khoảng cách tới mã QR.
    """
    block_accounts: List[AccountCandidate] = []
    block_amounts: List[int] = []
    total_amount: Optional[int] = None
    line_item_amounts: List[int] = []
    prev_norm = ""
    acc_anchor_idx = None

    # Khoảng cách tối thiểu của khối tới mã QR
    min_dist = None
    for ln in block_lines:
        d = getattr(ln, "distance", None)
        if d is not None:
            if min_dist is None or d < min_dist:
                min_dist = d

    norms = [normalize(ln.text) for ln in block_lines]
    for idx, line in enumerate(block_lines):
        norm = norms[idx]
        next_norm = norms[idx + 1] if idx + 1 < len(norms) else ""
        dist = getattr(line, "distance", None)

        accs, amts = _extract_numbers(
            line,
            prev_norm,
            dist,
            target_acc=target_acc,
            target_acc_raw=target_acc_raw,
            qr_bbox=qr_bbox,
            next_norm=next_norm,
        )
        if any(a.source in ("standee_matched", "keyword") for a in accs):
            acc_anchor_idx = idx
        block_accounts.extend(accs)
        block_amounts.extend(amts)

        line_has_total = bool(_TOTAL_AMOUNT_KW.search(norm)) or bool(
            prev_norm and _TOTAL_AMOUNT_KW.search(prev_norm) and not any(ch.isdigit() for ch in prev_norm)
        )
        line_has_item = bool(_LINE_ITEM_KW.search(norm))
        if amts:
            if line_has_total:
                total_amount = max(amts)
            elif line_has_item:
                line_item_amounts.extend(amts)

        prev_norm = norm

    block_text = " ".join(ln.text for ln in block_lines)
    norm_block_text = normalize(block_text)
    bank_ids = find_bank_ids(norm_block_text)
    bank_names = [bank_display_name(b) for b in bank_ids]

    name_cands = _extract_names(
        block_lines,
        acc_anchor_idx=acc_anchor_idx,
        target_name=target_name,
        qr_bbox=qr_bbox,
    )
    chosen_name = None
    for pref_src in ("keyword", "standee_adjacent", "upper"):
        c = next((n.name for n in name_cands if n.source == pref_src), None)
        if c:
            chosen_name = c
            break

    best_accs: dict = {}
    for a in block_accounts:
        cur = best_accs.get(a.number)
        key = (_SOURCE_RANK.get(a.source, 3), a.distance if a.distance is not None else 1e9)
        if cur is None or key < (_SOURCE_RANK.get(cur.source, 3), cur.distance if cur.distance is not None else 1e9):
            best_accs[a.number] = a

    sorted_accs = sorted(
        best_accs.values(),
        key=lambda a: (_SOURCE_RANK.get(a.source, 3), a.distance if a.distance is not None else 1e9),
    )

    has_labeled_acc = any(a.source == "keyword" for a in sorted_accs)
    has_labeled_name = any(n.source == "keyword" for n in name_cands)

    block_dict = {
        "lines": [ln.text for ln in block_lines],
        "distance_to_qr": min_dist,
        "account_candidates": [a.model_dump() for a in sorted_accs],
        "account_numbers": [a.number for a in sorted_accs],
        "bank_ids": bank_ids,
        "bank_names": bank_names,
        "name_candidates": [n.model_dump() for n in name_cands],
        "account_name": chosen_name,
        "total_amount": total_amount,
        "line_item_amounts": line_item_amounts,
        "all_amounts": sorted(set(block_amounts)),
        "has_labeled_account": has_labeled_acc,
        "has_labeled_name": has_labeled_name,
    }
    block_dict["selection_score"] = _score_payment_block(block_dict)
    return block_dict


def _score_payment_block(block: dict) -> float:
    """
    P0-3: Deterministic multi-feature score for payment block selection.
    Combines payment-label anchors, labeled account number, labeled bank,
    labeled recipient, payable/total amount label, number of coherent fields,
    same-block relationships, and spatial proximity to QR.
    QR distance is only ONE feature. No ML, no network.
    """
    score = 0.0

    # 1. Payment-label anchors (e.g. "thanh toan", "chuyen khoan", "payment")
    lines_norm = [normalize(l) for l in block.get("lines", [])]
    has_anchor = any(bool(_PAYMENT_ANCHOR_KW.search(ln)) for ln in lines_norm)
    if has_anchor:
        score += 25.0

    # 2. Labeled account number anchor (chỉ tính ứng viên STK thực, không tính số điện thoại/mã rời)
    payment_accs = [
        a for a in block.get("account_candidates", [])
        if a.get("source") in ("keyword", "standee_matched", "standee_adjacent", "standee_near", "masked_ref")
    ]
    if block.get("has_labeled_account"):
        score += 40.0
    elif payment_accs:
        score += 15.0

    # 3. Labeled bank
    if block.get("bank_ids"):
        score += 30.0

    # 4. Labeled recipient / account holder
    if block.get("has_labeled_name"):
        score += 30.0
    elif block.get("account_name"):
        score += 15.0

    # 5. Payable / total amount label
    if block.get("total_amount") is not None:
        score += 30.0

    # 6. Number of coherent payment fields present in this block
    coherent_fields = 0
    if payment_accs:
        coherent_fields += 1
    if block.get("bank_ids"):
        coherent_fields += 1
    if block.get("account_name") or block.get("name_candidates"):
        coherent_fields += 1
    if block.get("total_amount") is not None:
        coherent_fields += 1

    score += coherent_fields * 20.0

    # 7. Same-block relationship: has both account and bank/name together
    if payment_accs and (block.get("bank_ids") or block.get("account_name")):
        score += 25.0

    # 8. Spatial proximity to QR (QR distance penalty)
    dist = block.get("distance_to_qr")
    if dist is not None:
        score -= min(dist * 15.0, 60.0)
    else:
        score -= 20.0

    return round(score, 2)


# ─── Entry point ──────────────────────────────────────────────────────────
def extract_context(
    lines: Iterable[TextLine],
    qr_bbox: Optional[Sequence[float]] = None,
    source: str = "ocr",
    target_vietqr: Optional[object] = None,
    other_qr_bboxes: Optional[Sequence[Sequence[float]]] = None,
) -> OCRData:
    """
    Trích xuất ngữ cảnh xung quanh mã QR với liên kết bằng chứng không gian:
    - lines: danh sách dòng chữ
    - qr_bbox: (x, y, w, h) của mã QR
    - target_vietqr: VietQRData từ TLV (nếu có) để dò tìm có hướng dẫn (Guided Matching)
    - other_qr_bboxes: danh sách bbox các mã QR khác trên cùng ảnh (phân vùng Voronoi chống nhiễm chéo 2 standee)
    """
    valid_others = [b for b in (other_qr_bboxes or []) if b is not None and len(b) == 4]

    # Tạo bản sao riêng biệt cho từng mã QR để tránh ghi đè/nhiễm độc cache khi ảnh có nhiều mã QR
    lines_list: List[TextLine] = []
    for ln in lines:
        if not ln.text or not ln.text.strip():
            continue
        rel_pos = ln.relative_pos
        if qr_bbox is not None and len(qr_bbox) == 4 and ln.cy is not None and ln.cx is not None:
            qx, qy, qw, qh = qr_bbox
            if ln.cy < qy:
                rel_pos = "above"
            elif ln.cy > qy + qh:
                rel_pos = "below"
            elif ln.cx < qx:
                rel_pos = "left"
            elif ln.cx > qx + qw:
                rel_pos = "right"
            else:
                rel_pos = "inside"

        dist = _distance(ln, qr_bbox)
        # Phân vùng không gian Voronoi khi có >= 2 mã QR trên cùng ảnh (vd 2 standee đặt cạnh nhau trên quầy):
        # nếu dòng chữ nằm gần rõ rệt một mã QR khác (và không phải dòng tiêu đề/tổng tiền chung của hoá đơn),
        # thì dòng đó thuộc standee của mã QR kia — không cho nhiễm chéo sang mã QR đang xét.
        if dist is not None and valid_others:
            other_dists = [od for od in (_distance(ln, ob) for ob in valid_others) if od is not None]
            if other_dists and min(other_dists) < 0.85 * dist:
                ln_norm = normalize(ln.text)
                if not (_TOTAL_AMOUNT_KW.search(ln_norm) or _INVOICE_KW.search(ln_norm)):
                    continue

        fresh_ln = TextLine(
            text=ln.text,
            conf=ln.conf,
            cx=ln.cx,
            cy=ln.cy,
            w=ln.w,
            h=ln.h,
            relative_pos=rel_pos,
        )
        setattr(fresh_ln, "distance", dist)
        lines_list.append(fresh_ln)

    if not lines_list:
        return OCRData(source=source if source != "ocr" else "none", context_type="empty")

    target_acc = None
    target_acc_raw = None
    target_name = None
    if target_vietqr is not None:
        raw_acc = getattr(target_vietqr, "account_number", None)
        if raw_acc:
            target_acc_raw = re.sub(r"\s+", "", raw_acc).upper()
            target_acc = re.sub(r"\D", "", raw_acc)
        target_name = getattr(target_vietqr, "account_name", None)

    # Phân cụm không gian thành các khối bằng chứng
    clustered = _cluster_lines(lines_list, qr_bbox=qr_bbox)
    raw_blocks = [
        _extract_block_evidence(
            blk,
            qr_bbox=qr_bbox,
            target_acc=target_acc,
            target_acc_raw=target_acc_raw,
            target_name=target_name,
        )
        for blk in clustered
    ]
    # P0-3: Sắp xếp các khối theo điểm bằng chứng thanh toán kết hợp cự ly QR
    raw_blocks.sort(
        key=lambda b: (
            -b.get("selection_score", 0.0),
            b["distance_to_qr"] if b["distance_to_qr"] is not None else 1e9,
        )
    )


    # Thu thập dữ liệu trang tổng thể (ưu tiên khối gần QR nhất trước)
    merged_accounts = []
    seen_acc = set()
    for blk in raw_blocks:
        for acc_dict in blk["account_candidates"]:
            cand = AccountCandidate(**acc_dict)
            if cand.number not in seen_acc:
                seen_acc.add(cand.number)
                merged_accounts.append(cand)

    merged_bank_ids = []
    for blk in raw_blocks:
        for bid in blk["bank_ids"]:
            if bid not in merged_bank_ids:
                merged_bank_ids.append(bid)

    merged_names = []
    seen_names = set()
    for blk in raw_blocks:
        for name_dict in blk["name_candidates"]:
            ncand = NameCandidate(**name_dict)
            if ncand.name not in seen_names:
                seen_names.add(ncand.name)
                merged_names.append(ncand)

    merged_names.sort(key=lambda n: _NAME_SOURCE_RANK.get(n.source, 3))
    primary_name = next((n.name for n in merged_names if n.source == "keyword"), None) or next(
        (b["account_name"] for b in raw_blocks if b.get("account_name")), None
    )
    all_page_amounts = sorted(set(amt for blk in raw_blocks for amt in blk["all_amounts"]))

    raw_text = " ".join(ln.text for ln in lines_list)
    norm_text = normalize(raw_text)

    return OCRData(
        raw_text=raw_text,
        source=source,
        context_type=detect_context_type(norm_text, merged_accounts, merged_names, merged_bank_ids),
        bank_ids=merged_bank_ids,
        bank_names=[bank_display_name(b) for b in merged_bank_ids],
        account_candidates=merged_accounts,
        account_numbers=[a.number for a in merged_accounts],
        name_candidates=merged_names,
        account_name=primary_name,
        amounts=all_page_amounts,
        payment_blocks=raw_blocks,
    )
