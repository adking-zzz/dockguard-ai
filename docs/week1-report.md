# BÁO CÁO TIẾN ĐỘ PROJECT 1 — TUẦN 1

**Đề tài:** Xây dựng hệ thống kiểm duyệt mã nguồn tự động ứng dụng AI Agent trước khi triển khai Docker thông qua GitHub Actions.

**Tên sản phẩm:** DockGuard AI

**Sinh viên:** [Điền họ tên và MSSV]

**Giảng viên hướng dẫn:** [Điền thông tin]

> Bản nháp báo cáo cuối tuần 1. Bổ sung ảnh, đường dẫn lượt chạy và số liệu thực tế trước khi nộp. Các thành phần scanner, policy và AI Agent ở chương 3 là thiết kế dự kiến, chưa phải chức năng hoàn thành.

## CHƯƠNG 1. GIỚI THIỆU ĐỀ TÀI

### 1.1. Lý do lựa chọn đề tài

Việc áp dụng Docker và CI/CD giúp tự động hóa quá trình xây dựng và phân phối phần mềm, giảm thao tác thủ công và nâng cao tính nhất quán. Tuy nhiên, quá trình build thành công không đồng nghĩa với việc ứng dụng đáp ứng yêu cầu bảo mật. Mã nguồn có thể chứa thông tin xác thực viết cứng, Dockerfile có thể sử dụng cấu hình không an toàn, còn Docker image có thể chứa các thành phần có lỗ hổng đã biết.

Đề tài đề xuất DockGuard AI nhằm đưa cơ chế kiểm duyệt bảo mật vào GitHub Actions trước khi phát hành image lên Docker Hub. Hệ thống kết hợp nhiều phương pháp kiểm tra với chính sách bảo mật và AI Agent hỗ trợ giải thích kết quả, giúp lập trình viên nhận biết vấn đề và hướng khắc phục.

### 1.2. Phát biểu bài toán

Đầu vào gồm mã nguồn Python, Dockerfile, Docker image đã build và chính sách bảo mật. Hệ thống cần thu thập kết quả kiểm tra, đánh giá theo chính sách, xuất báo cáo và trả về trạng thái PASS hoặc FAIL. Khi có vi phạm thuộc điều kiện chặn hoặc lỗi scanner bắt buộc, hệ thống không cho phép workflow tiếp tục push image. AI Agent hỗ trợ giải thích, không quyết định trạng thái kiểm duyệt.

### 1.3. Mục tiêu đề tài

- Xây dựng các module kiểm tra mã nguồn Python và Dockerfile.
- Tích hợp Trivy để kiểm tra lỗ hổng trong Docker image.
- Xây dựng Policy Engine và chính sách bảo mật cấu hình bằng YAML.
- Tích hợp AI Agent để tổng hợp, giải thích và đề xuất khắc phục.
- Đóng gói hệ thống thành Custom GitHub Action và kiểm thử cơ chế kiểm duyệt trước khi phát hành image.

### 1.4. Đối tượng và phạm vi nghiên cứu

Đối tượng nghiên cứu gồm quy trình CI/CD, Docker, kiểm tra bảo mật tự động và AI Agent. Phạm vi thực nghiệm tập trung vào ứng dụng Flask, Python, GitHub Actions và Docker Hub. Đề tài không hướng đến xây dựng cơ sở dữ liệu CVE riêng, thay thế toàn bộ các scanner hiện có hoặc tự động triển khai lên môi trường production.

## CHƯƠNG 2. CƠ SỞ LÝ THUYẾT

### 2.1. Tổng quan DevOps và CI/CD

DevOps kết hợp phương pháp cộng tác, quy trình và công cụ nhằm tăng hiệu quả phát triển và vận hành phần mềm. Continuous Integration (CI) tập trung vào tích hợp thay đổi thường xuyên, kết hợp các bước build và kiểm thử tự động. Continuous Delivery (CD) hướng tới chuẩn bị phiên bản sẵn sàng phát hành, trong khi Continuous Deployment tự động triển khai phiên bản đã vượt qua các điều kiện kiểm tra lên môi trường đích.

Trong đề tài, pipeline thực hiện tự động build và push Docker image. Việc push image lên Docker Hub thuộc quá trình phân phối image, chưa đồng nghĩa với triển khai ứng dụng lên production. [1, 2]

### 2.2. Tổng quan DevSecOps

DevSecOps tích hợp hoạt động bảo mật vào vòng đời phát triển phần mềm. Việc kiểm tra mã nguồn, cấu hình và các thành phần phụ thuộc sớm giúp nhận biết rủi ro trước khi phát hành. DockGuard AI áp dụng tư tưởng này bằng cơ chế Security Gate dựa trên các kết quả quét và chính sách được cấu hình. [3]

### 2.3. Công nghệ Docker

Docker hỗ trợ đóng gói ứng dụng và các thành phần cần thiết thành image. Container là môi trường thực thi được tạo từ image; Dockerfile định nghĩa các chỉ dẫn dùng để xây dựng image. Docker Hub là dịch vụ lưu trữ và phân phối image.

Ứng dụng mẫu sử dụng Flask, base image Python và người dùng không phải root. Image có thể được build trên máy cá nhân hoặc trên GitHub-hosted Runner. Tag theo Git commit SHA hỗ trợ đối chiếu giữa phiên bản mã nguồn và phiên bản image. [4]

### 2.4. GitHub Actions

GitHub Actions là nền tảng tự động hóa tích hợp trong GitHub. Workflow được mô tả bằng YAML trong thư mục `.github/workflows`, kích hoạt theo Event và bao gồm các Job, Step chạy trên Runner.

Workflow `hello.yml` minh họa sự kiện push và chạy thủ công. Workflow `docker-ci.yml` thực hiện checkout, build, login và push Docker image. Thông tin xác thực Docker Hub được quản lý bằng GitHub Secrets; Access Token được đưa vào lệnh đăng nhập thông qua đầu vào chuẩn thay vì viết trực tiếp vào mã nguồn. [5, 6]

### 2.5. Khảo sát các công cụ liên quan

Trivy hỗ trợ quét lỗ hổng trong Docker image, cung cấp thông tin về package, CVE, mức độ nghiêm trọng và bản vá nếu có. Công cụ được lựa chọn để tích hợp vào module quét image. [7]

Hadolint phân tích tĩnh Dockerfile dựa trên bộ quy tắc; có thể phát hiện các vấn đề như dùng tag latest, sử dụng WORKDIR tương đối hoặc cấu hình người dùng không phù hợp. Đề tài tham khảo Hadolint để xây dựng các quy tắc Dockerfile cơ bản. [8]

SonarQube hỗ trợ phân tích chất lượng và bảo mật mã nguồn, đồng thời cung cấp Quality Gate để đánh giá kết quả dựa trên điều kiện được cấu hình. Đề tài tham khảo phương pháp phân tích tĩnh và tư tưởng kiểm duyệt theo điều kiện. [9]

| Công cụ | Thế mạnh | Vai trò trong DockGuard AI |
|---|---|---|
| Trivy | Quét CVE trong image | Tích hợp trực tiếp |
| Hadolint | Kiểm tra Dockerfile | Tham khảo quy tắc |
| SonarQube | Phân tích mã nguồn và Quality Gate | Tham khảo kiến trúc |

## CHƯƠNG 3. THIẾT KẾ VÀ THỰC NGHIỆM BAN ĐẦU

### 3.1. Kiến trúc hệ thống đề xuất

```text
GitHub Repository -> GitHub Actions -> Build Docker Image
                                             |
                                      Security Scanner
                                     /       |        \
                                   Code  Dockerfile  Image
                                     \       |        /
                                      Findings / JSON
                                       /           \
                                  AI Agent     Policy Engine <-- policy.yml
                                       |           |
                                    Report     PASS / FAIL
                                                /       \
                                           Push Hub    Block Push
```

Security Scanner thu thập kết quả từ ba đối tượng kiểm tra. Policy Engine đánh giá dữ liệu theo chính sách và quyết định PASS/FAIL. AI Agent hỗ trợ giải thích và đề xuất khắc phục. Báo cáo tổng hợp kết quả scanner, quyết định kiểm duyệt và phần giải thích AI nếu khả dụng.

Hệ thống dự kiến chặn push khi scanner bắt buộc gặp lỗi hoặc kết quả vi phạm chính sách. Nếu dịch vụ AI không khả dụng, cơ chế kiểm duyệt theo chính sách vẫn hoạt động. Chi tiết trách nhiệm, dữ liệu và xử lý ngoại lệ được trình bày trong `architecture.md`.

### 3.2. Kết quả thực nghiệm ban đầu

| Nội dung | Trạng thái ghi nhận |
|---|---|
| Ứng dụng Flask và Docker | Đã thực hành trong ngày 3; bổ sung ảnh API và container |
| GitHub Actions | Đã thực hành workflow cơ bản trong ngày 4; bổ sung ảnh lượt chạy |
| Pipeline Docker CI | Người thực hiện xác nhận hoàn thành ngày 5; bổ sung URL lượt chạy, tag và ảnh Docker Hub |
| Hadolint | Log thực tế ghi nhận hai INFO: DL3059, DL3066; exit code 1 |
| Trivy | Cần bổ sung số liệu và ảnh quét thực tế từ ngày 6 |
| SonarQube | Khảo sát lý thuyết |
| Kiến trúc | Bản thiết kế dự kiến cuối tuần 1 |

Kết quả Hadolint không ghi nhận ERROR hoặc WARNING trong log được cung cấp. DL3059 đề xuất xem xét gộp các chỉ dẫn RUN liên tiếp; DL3066 khuyến nghị sử dụng UID dạng số. Hai thông báo không chứng minh Dockerfile hoàn toàn an toàn.

**Thông tin cần bổ sung từ thực nghiệm:**

- URL repository và URL lượt chạy Docker CI thành công: [Điền URL thực tế].
- Docker Hub repository, tag SHA hoặc digest: [Điền giá trị thực tế].
- Kết quả API `/` và `/health`: [Điền hoặc đính kèm ảnh].
- Phiên bản Trivy, image được quét, ngày quét, số lượng HIGH và CRITICAL: [Điền từ kết quả thực tế].
- Ảnh minh chứng: lưu tại `docs/screenshots/`, chọn các ảnh đã thực sự chụp.

### 3.3. Hạn chế hiện tại

Pipeline tuần 1 mới tự động hóa build và push image; chưa tích hợp cơ chế kiểm duyệt bảo mật bắt buộc. Việc khảo sát công cụ chưa chứng minh đầy đủ khả năng phát hiện của hệ thống dự kiến. Ứng dụng Flask là ứng dụng minh họa, không phải cấu hình production. AI Agent, Policy Engine và Custom Action chưa được triển khai.

### 3.4. Kế hoạch tuần 2

Nghiên cứu các lỗi bảo mật thường gặp; xây dựng Code Scanner, Dockerfile Scanner, tích hợp Trivy, định nghĩa `policy.yml`, xây dựng Policy Engine, tích hợp PASS/FAIL vào GitHub Actions và kiểm thử các trường hợp hợp lệ/vi phạm.

## KẾT LUẬN TUẦN 1

Tuần 1 tập trung xây dựng kiến thức nền tảng, ứng dụng thực nghiệm và pipeline tự động hóa, đồng thời khảo sát các công cụ liên quan để xác định kiến trúc hệ thống. Đây là cơ sở triển khai các module kiểm duyệt bảo mật ở tuần 2 và AI Agent ở tuần 3.

## TÀI LIỆU THAM KHẢO

1. AWS, DevOps: https://aws.amazon.com/devops/what-is-devops/
2. AWS, Continuous Delivery: https://aws.amazon.com/devops/continuous-delivery/
3. AWS, DevSecOps: https://aws.amazon.com/what-is/devsecops/
4. Docker Documentation: https://docs.docker.com/
5. GitHub Actions Documentation: https://docs.github.com/en/actions
6. Docker, Personal access tokens: https://docs.docker.com/security/access-tokens/personal-access-tokens/
7. Trivy Documentation: https://trivy.dev/
8. Hadolint: https://github.com/hadolint/hadolint
9. Sonar Documentation: https://docs.sonarsource.com/

Nguồn kế hoạch nội bộ: Kế hoạch Project 1 – DockGuard AI (4 tuần) và Kế hoạch tuần 1. Các liên kết trên là tài liệu tham khảo đã sử dụng trong quá trình học; không thay thế minh chứng thực nghiệm.
