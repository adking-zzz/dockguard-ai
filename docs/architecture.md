# DockGuard AI — Thiết kế kiến trúc hệ thống

**Trạng thái:** Bản thiết kế cuối tuần 1; các module kiểm duyệt và AI chưa được triển khai.

## 1. Bài toán và phạm vi

DockGuard AI kiểm tra mã nguồn Python, Dockerfile và Docker image trước khi cho phép GitHub Actions push image lên Docker Hub. Hệ thống kết hợp scanner, chính sách bảo mật và AI Agent; AI không quyết định trạng thái kiểm duyệt. Ứng dụng Flask là đối tượng thực nghiệm. Việc push lên Docker Hub là phân phối image, không đồng nghĩa với triển khai lên production.

## 2. Kiến trúc hiện tại

```text
Developer -> GitHub -> GitHub Actions
                         |
                      Checkout
                         |
                     Docker Build
                         |
                    Docker Login
                         |
                      Docker Push
                         |
                      Docker Hub
```

## 3. Kiến trúc đề xuất

```text
Developer -> GitHub Repository -> GitHub Actions
                                      |
                                   Checkout
                                      |
                               Build Docker Image
                                      |
                    +-----------------v------------------+
                    |         DockGuard AI Action        |
                    |                                    |
                    |           Security Scanner         |
                    |    /            |             \    |
                    | Code        Dockerfile       Image |
                    | Scanner       Scanner       Scanner|
                    |    \            |             /    |
                    |          Findings / JSON           |
                    |           /           \            |
                    |     AI Agent      Policy Engine <-- policy.yml
                    |         |             |            |
                    |         +--> Report <-+            |
                    |                       |            |
                    +-----------------------v------------+
                                       PASS / FAIL
                                      /           \
                                    PASS          FAIL
                                     |             |
                                Login & Push   Block Push
                                     |
                                  Docker Hub
```

Sơ đồ theo kế hoạch ngày 7: build image trước khi gọi DockGuard AI Action; các scanner cùng cung cấp dữ liệu cho AI Agent và Policy Engine. Có thể tối ưu sau bằng cách kiểm tra mã nguồn/Dockerfile trước build, nhưng đây không phải yêu cầu triển khai tuần 1.

## 4. Thành phần và trách nhiệm

| Thành phần | Đầu vào | Đầu ra | Giai đoạn |
|---|---|---|---|
| Code Scanner (`code_scanner.py`) | Mã nguồn Python | Các phát hiện như hardcoded secrets | Tuần 2 |
| Dockerfile Scanner (`docker_scanner.py`) | Dockerfile | Vi phạm quy tắc cấu hình | Tuần 2 |
| Image Scanner (`trivy_scanner.py`) | Docker image | Lỗ hổng từ Trivy | Tuần 2 |
| Security Policy (`policy.yml`) | Tiêu chuẩn do người dùng cấu hình | Điều kiện kiểm duyệt | Tuần 2 |
| Policy Engine (`policy_engine.py`) | Findings, trạng thái scanner, policy | PASS/FAIL và lý do | Tuần 2 |
| AI Agent | Kết quả đã chuẩn hóa | Giải thích, đề xuất khắc phục | Tuần 3 |
| Security Report | Findings, quyết định, giải thích AI nếu có | Báo cáo Markdown | Tuần 3 |
| Custom GitHub Action | Mã nguồn, image, policy | Báo cáo và trạng thái thực thi | Tuần 4 |

## 5. Luồng xử lý

1. Developer push code lên nhánh main; GitHub Actions khởi chạy workflow.
2. Runner checkout mã nguồn và build image gắn tag theo commit SHA.
3. DockGuard AI thực hiện ba nhóm kiểm tra, thu thập trạng thái thực thi và chuẩn hóa kết quả.
4. Policy Engine đọc `policy.yml` và đánh giá kết quả, độc lập với AI Agent.
5. AI Agent hỗ trợ giải thích và đề xuất khắc phục dựa trên dữ liệu quét; không được thay đổi quyết định kiểm duyệt.
6. Hệ thống xuất báo cáo gồm kết quả scanner, trạng thái kiểm duyệt và nội dung AI nếu có.
7. Nếu PASS, bước login/push được phép chạy. Nếu FAIL hoặc scanner bắt buộc gặp lỗi, bước kiểm duyệt trả về mã khác 0 và bước push bị bỏ qua.

## 6. Quy tắc an toàn và xử lý ngoại lệ

| Tình huống | Hành vi dự kiến |
|---|---|
| Scanner chạy thành công; không vi phạm chính sách | PASS |
| Phát hiện vi phạm bị chính sách chặn | FAIL |
| Scanner bắt buộc lỗi, không có kết quả hợp lệ | FAIL, không push |
| File policy không hợp lệ | FAIL, không push |
| AI API lỗi hoặc không khả dụng | Vẫn kiểm duyệt theo policy; báo cáo ghi rõ thiếu phân tích AI |
| Build image thất bại | Workflow thất bại; không push |

PASS chỉ có nghĩa là đáp ứng các điều kiện đã kiểm tra, không chứng nhận an toàn tuyệt đối. Không ghi token, mật khẩu hoặc nội dung secret phát hiện được vào log hoặc gửi sang API AI; chỉ cung cấp dữ liệu đã che thông tin nhạy cảm. Không để AI tự thực thi lệnh hoặc tự sửa mã nguồn trong phạm vi hiện tại.

## 7. Hợp đồng dữ liệu dự kiến (chưa chốt)

Ví dụ một finding đã chuẩn hóa:

```json
{
  "scanner": "dockerfile",
  "rule_id": "DG-D001",
  "severity": "HIGH",
  "file": "Dockerfile",
  "line": 13,
  "message": "Container configured to run as root"
}
```

Đây là ví dụ giả định, không phải kết quả Dockerfile hiện tại. Trạng thái scanner cần được lưu riêng để phân biệt quét thành công không có finding với lỗi scanner. Schema, quy tắc và cách đặt tên file sẽ được chốt trong tuần 2.

## 8. Lộ trình triển khai

- Tuần 1: nền tảng Flask, Docker, CI/CD và khảo sát công cụ.
- Tuần 2: scanner, Trivy, policy và cơ chế PASS/FAIL.
- Tuần 3: LLM API, tool calling, agent loop, giải thích và báo cáo.
- Tuần 4: Custom Action, tích hợp, kiểm thử, tài liệu và demo.

Nguồn định hướng: Kế hoạch Project 1 – DockGuard AI (4 tuần) và Kế hoạch tuần 1, mục Ngày 7. Các hợp đồng dữ liệu và quy tắc xử lý ngoại lệ là đề xuất thiết kế chi tiết, chưa phải chức năng đã thực hiện.
