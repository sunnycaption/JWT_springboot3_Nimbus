# Spring Boot 3 JWT Authentication với Nimbus JOSE + JWT & Quản lý Token trong MySQL

Dự án bài tập môn **Lập trình Web (WEBPR330479)**, xây dựng hệ thống xác thực và phân quyền bằng **Spring Boot 3**, **Spring Security 6**, **Spring Data JPA**, **MySQL**, **Thymeleaf**, **Bootstrap 5 + jQuery AJAX**, sử dụng **Nimbus JOSE + JWT** thay thế hoàn toàn `jjwt` và bổ sung quản lý vòng đời **Access Token / Refresh Token / Revoke Token** trong cơ sở dữ liệu MySQL.

---

## 1. Công nghệ sử dụng

- **Java 17+** & **Spring Boot 3.3.5**
- **Spring Security 6** (Stateless JWT Filter Chain + CORS)
- **Spring Data JPA** & **MySQL 8**
- **Nimbus JOSE + JWT (`com.nimbusds:nimbus-jose-jwt:9.41.2`)**: Ký (`MACSigner` HS256) và xác thực (`MACVerifier`) JWT chuẩn RFC 7515 / RFC 7519
- **Thymeleaf + Bootstrap 5 + jQuery 3.7**
- **Lombok**

---

## 2. Cấu trúc Project (`vn.iotstar`)

```text
src/main/java/vn/iotstar
├── JwtSpringboot3Application.java
├── configs
│   ├── ApplicationConfiguration.java
│   └── SecurityConfiguration.java
├── controllers
│   ├── AuthController.java              # View controller (/login, /user/profile)
│   ├── AuthenticationController.java    # REST API (/auth/signup, /login, /refresh-token, /logout)
│   └── UserController.java              # REST API (/users/me, /users/)
├── entity
│   ├── Token.java                       # Bảng tokens quản lý trạng thái revoked / expired
│   └── User.java                        # Bảng users implements UserDetails
├── exception
│   ├── GlobalExceptionHandler.java      # Trả về ProblemDetail chuẩn RFC 7807
│   └── TokenException.java
├── filter
│   └── JwtAuthenticationFilter.java     # Verify Nimbus JWT + kiểm tra trạng thái trong MySQL
├── models
│   ├── LoginResponse.java
│   ├── LoginUserModel.java
│   ├── RefreshTokenRequest.java
│   └── RegisterUserModel.java
├── repository
│   ├── TokenRepository.java
│   └── UserRepository.java
└── services
    ├── AuthenticationService.java
    ├── JwtService.java                  # Triển khai hoàn toàn bằng Nimbus JOSE + JWT
    ├── TokenService.java
    └── UserService.java
```

---

## 3. Hướng dẫn cài đặt & chạy dự án

### Bước 1: Cấu hình MySQL
Kiểm tra `src/main/resources/application.properties`:
```properties
server.port=8005
spring.datasource.url=jdbc:mysql://localhost:3306/jwt_springboot3?createDatabaseIfNotExist=true&serverTimezone=UTC&allowPublicKeyRetrieval=true&useSSL=false
spring.datasource.username=root
spring.datasource.password=1234567@a$
```
*(Thay đổi `username` / `password` nếu MySQL máy bạn dùng mật khẩu khác.)*

### Bước 2: Build & Run
```bash
mvn clean spring-boot:run
```
Hoặc chạy test tích hợp (sử dụng H2 in-memory):
```bash
mvn test
```

Truy cập giao diện web tại:
- Trang đăng nhập / đăng ký: `http://localhost:8005/login`
- Trang thông tin cá nhân: `http://localhost:8005/user/profile`

---

## 4. Hướng dẫn kiểm thử API bằng Postman

### 1. Đăng ký tài khoản (`POST /auth/signup`)
- **URL:** `POST http://localhost:8005/auth/signup`
- **Body (raw JSON):**
```json
{
  "fullName": "Nguyễn Văn A",
  "email": "vana@iotstar.vn",
  "password": "password123"
}
```
- **Kết quả mong đợi:** `200 OK` kèm thông tin `User` (mật khẩu đã mã hóa BCrypt trong DB).

### 2. Đăng nhập (`POST /auth/login`)
- **URL:** `POST http://localhost:8005/auth/login`
- **Body (raw JSON):**
```json
{
  "email": "vana@iotstar.vn",
  "password": "password123"
}
```
- **Kết quả mong đợi:** `200 OK` trả về:
```json
{
  "token": "<ACCESS_TOKEN>",
  "refreshToken": "<REFRESH_TOKEN>",
  "expiresIn": 3600000
}
```
- Hệ thống tự động revoke các token cũ của user (nếu có) và lưu cặp token mới vào bảng `tokens` trong MySQL.

### 3. Lấy thông tin người dùng hiện tại (`GET /users/me`)
- **URL:** `GET http://localhost:8005/users/me`
- **Authorization:** `Bearer Token` -> dán `<ACCESS_TOKEN>`
- **Kết quả mong đợi:** `200 OK` trả về thông tin user đang đăng nhập.

### 4. Làm mới Token (`POST /auth/refresh-token`)
- **URL:** `POST http://localhost:8005/auth/refresh-token`
- **Body (raw JSON):**
```json
{
  "refreshToken": "<REFRESH_TOKEN>"
}
```
- **Kết quả mong đợi:** `200 OK` trả về cặp `token` và `refreshToken` mới. Token cũ bị đánh dấu `revoked = true, expired = true` trong bảng `tokens`.

### 5. Đăng xuất / Thu hồi Token (`POST /auth/logout` hoặc `POST /auth/revoke`)
- **URL:** `POST http://localhost:8005/auth/logout`
- **Authorization:** `Bearer Token` -> dán `<ACCESS_TOKEN>`
- **Kết quả mong đợi:** `200 OK`:
```json
{
  "message": "Logged out and token revoked successfully"
}
```

### 6. Kiểm tra gọi lại API sau khi Revoke (`GET /users/me`)
- **URL:** `GET http://localhost:8005/users/me`
- **Authorization:** `Bearer Token` -> dùng lại `<ACCESS_TOKEN>` đã bị logout/revoke ở bước 5
- **Kết quả mong đợi:** `401 Unauthorized` kèm `ProblemDetail`:
```json
{
  "type": "about:blank",
  "title": "Unauthorized",
  "status": 401,
  "detail": "Token has been revoked",
  "instance": "/users/me",
  "description": "The JWT token is expired, revoked, or invalid"
}
```
