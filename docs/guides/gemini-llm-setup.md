

### 1. Tạo Repository Secret (tab **Secrets**)
Vào repo trên GitHub → **Settings** → **Secrets and variables** → **Actions** → chọn tab **Secrets** → bấm **New repository secret**:

| Name | Value | Ghi chú |
|---|---|---|
| `LLM_API_KEY` | `<API key Gemini từ Google AI Studio>` | Tuyệt đối chỉ lưu ở **Secrets**, không lưu ở Variables |

---

### 2. Tạo Repository Variables (tab **Variables**)
Chuyển sang tab **Variables** → bấm **New repository variable** cho từng biến sau:

| Name | Value | Bắt buộc? | Ghi chú |
|---|---|---|---|
| `LLM_PROVIDER` | `gemini` | Có | Nếu thiếu, Agent mặc định dùng `anthropic` |
| `LLM_MODEL` | `gemini-3.1-flash-lite` | Tùy chọn | Nếu bỏ trống, mặc định là `gemini-2.5-flash` |
| `SECURITY_GATE_MODE` | `ai-assisted` | Nên đặt | Nếu bỏ trống, Quality Gate mặc định chạy `traditional` (không dùng kết luận của AI để gỡ báo nhầm hay chặn lỗi logic mới) |

*(Không cần tạo `LLM_BASE_URL` vì `config.py` đã cấu hình sẵn endpoint OpenAI-compatible của Google cho `gemini`.)*

---

### 3. (Cách nhanh) Tạo bằng GitHub CLI (`gh`)
Nếu máy đã cài và đăng nhập `gh`, chạy thẳng trong terminal:

```bash
gh secret set LLM_API_KEY --body "DAN_KEY_GEMINI_CUA_BAN"
gh variable set LLM_PROVIDER --body "gemini"
gh variable set LLM_MODEL --body "gemini-3.1-flash-lite"
gh variable set SECURITY_GATE_MODE --body "ai-assisted"
```

---

### 4. Lưu ý để GitHub Actions chạy đúng
- **Không commit key thật lên repo:** trên máy local chỉ dùng biến môi trường tạm trong phiên terminal (`$env:LLM_API_KEY = "..."`), còn trên GitHub chỉ lưu trong **Secrets**.

