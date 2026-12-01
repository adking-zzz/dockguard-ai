# Khảo sát công cụ kiểm duyệt bảo mật — Ngày 6

| Tiêu chí | Trivy | Hadolint | SonarQube |
|---|---|---|---|
| Đối tượng chính | Image, package, filesystem | Dockerfile | Mã nguồn |
| Quét CVE trong image | Có | Không | Không phải chức năng chính |
| Kiểm tra Dockerfile | Có, chế độ cấu hình | Có, chuyên về lint | Tùy khả năng phân tích |
| Phân tích chất lượng code | Không phải chức năng chính | Quy tắc Dockerfile | Có |
| Kiểm soát pipeline | Exit code | Exit code/ngưỡng severity | Quality Gate |
| Vai trò trong đề tài | Tích hợp trực tiếp | Tham khảo bộ quy tắc | Tham khảo phân tích tĩnh và Quality Gate |

## Kết quả thực nghiệm đã ghi nhận

Hadolint kiểm tra Dockerfile chính của project và trả về hai thông báo INFO: DL3059 (nhiều RUN liên tiếp) và DL3066 (USER dùng tên thay vì UID số). Exit code ban đầu là 1. Không có thông báo ERROR hoặc WARNING trong log người thực hiện cung cấp. Đây là kết quả lint, không phải chứng nhận an toàn tuyệt đối.

Trivy: bổ sung kết quả thực tế từ ngày 6 (image/tag, phiên bản scanner, thời điểm quét, số HIGH/CRITICAL và ảnh minh chứng). Chưa có số liệu Trivy được cung cấp trong cuộc trao đổi để điền chính xác.

SonarQube: khảo sát lý thuyết; chưa có yêu cầu cài đặt hoặc chạy server trong tuần 1.

## Định hướng

DockGuard AI sẽ tự viết một số quy tắc kiểm tra Python và Dockerfile, tích hợp Trivy, chuẩn hóa kết quả rồi đánh giá bằng Policy Engine. AI Agent giải thích và đề xuất khắc phục, không quyết định PASS/FAIL. Đề tài không tuyên bố thay thế hoặc vượt trội các công cụ đã khảo sát.

## Tài liệu tham khảo

- Trivy: https://trivy.dev/
- Hadolint: https://github.com/hadolint/hadolint
- SonarQube: https://docs.sonarsource.com/
