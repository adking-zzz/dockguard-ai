# Kịch bản demo DockGuard AI

Mục tiêu là chứng minh một phát hiện đi từ dòng mã hoặc Dockerfile đến quyết định chặn phát hành. Dùng phần cuối để chỉ ra Gemini giải thích kết quả và cung cấp bằng chứng như thế nào.

## Chuẩn bị trước khi trình bày

1. Mở [lượt chạy tích hợp gần đây](https://github.com/adking-zzz/dockguard-ai/actions/workflows/action-integration.yml) và chọn một lượt thành công trên phiên bản đang trình bày.
2. Tải artifact `dockguard-action-integration`, giải nén và mở sẵn các tệp `security-report.json` và `source-findings.sarif` trong thư mục tương ứng.
3. Nếu artifact đã hết hạn, chủ repo có thể vào **Actions → DockGuard Action integration → Run workflow** và chọn nhánh chứa workflow. Ca demo tự tạo repo mẫu, build image và lưu báo cáo. Workflow này dùng policy kiểm thử riêng để số liệu thay đổi trong cơ sở dữ liệu Trivy không chi phối các ca thử về mã nguồn và Dockerfile.

## Trình bày bốn ca

| Thư mục | Kết quả | Nội dung trình bày |
|---|---|---|
| `clean/` | PASS | Repo có nhiều dịch vụ. `source-dir` chọn thư mục của dịch vụ đang kiểm duyệt. |
| `blocked/` | FAIL do `CODE-001` | Mở SARIF ở `services/api/config/settings.py`, dòng 3. Đối chiếu lý do chặn trong JSON và so sánh `image` với ca `clean/`. |
| `node/` | PASS | JSON ghi Python `not_applicable`. Dockerfile và Trivy đều chạy thành công. |
| `node-blocked/` | FAIL do `DOCKER-001` | Mở SARIF ở `Dockerfile.root`, dòng 4. Policy chặn cấu hình `USER 0` dù Trivy đã quét thành công. |

Hai cặp PASS/FAIL dùng lại image ID tương ứng để tách tác động của lỗi mã nguồn hoặc Dockerfile. Workflow tạo `Dockerfile.root` để quét cấu hình và giữ nguyên image Node.js đã build.

## Minh họa vai trò của Gemini

Mở [Docker CI #15](https://github.com/adking-zzz/dockguard-ai/actions/runs/47973132825). Chỉ ra lý do gate FAIL khi có 54 HIGH và 12 UNKNOWN, rồi mở phần phân tích AI trong job summary nếu còn truy cập được. Trong [tài liệu kiểm thử](testing.md#ai-evidence-review), số lượng phát hiện được Agent xem và số mã bằng chứng được trích dẫn đã được ghi lại để dùng khi artifact cũ hết hạn.

Kết thúc bằng ba bước trong kiến trúc. Scanner tạo kết quả, Policy Engine quyết định PASS/FAIL, và Gemini giải thích dựa trên bằng chứng đã lấy từ báo cáo.
