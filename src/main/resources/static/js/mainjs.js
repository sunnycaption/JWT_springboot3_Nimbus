$(document).ready(function () {
    const showAlert = function (selector, type, message) {
        const box = $(selector);
        if (!box.length) return;
        box.removeClass('d-none alert-success alert-danger alert-warning alert-info')
           .addClass('alert-' + type)
           .text(message);
    };

    const updateTokenPreview = function () {
        if ($('#accessTokenPreview').length) {
            $('#accessTokenPreview').text(localStorage.getItem('token') || '(none)');
            $('#refreshTokenPreview').text(localStorage.getItem('refreshToken') || '(none)');
        }
    };

    const refreshAccessToken = function () {
        const refreshToken = localStorage.getItem('refreshToken');
        if (!refreshToken) {
            return $.Deferred().reject().promise();
        }

        return $.ajax({
            type: 'POST',
            url: '/auth/refresh-token',
            contentType: 'application/json; charset=utf-8',
            dataType: 'json',
            data: JSON.stringify({ refreshToken: refreshToken })
        }).done(function (data) {
            localStorage.setItem('token', data.token);
            if (data.refreshToken) {
                localStorage.setItem('refreshToken', data.refreshToken);
            }
            updateTokenPreview();
        });
    };

    const loadUserProfile = function (allowRefreshRetry) {
        const token = localStorage.getItem('token');
        if (!token) {
            window.location.href = '/login';
            return;
        }

        updateTokenPreview();

        $.ajax({
            type: 'GET',
            url: '/users/me',
            dataType: 'json',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.getItem('token'));
            },
            success: function (data) {
                $('#profile').text(data.fullName || data.email);
                $('#profileEmail').text(data.email || '');
                if (data.images) {
                    $('#images').attr('src', data.images);
                }
            },
            error: function (xhr) {
                if (xhr.status === 401 && allowRefreshRetry && localStorage.getItem('refreshToken')) {
                    refreshAccessToken()
                        .done(function () {
                            loadUserProfile(false);
                        })
                        .fail(function () {
                            localStorage.clear();
                            window.location.href = '/login';
                        });
                } else {
                    localStorage.clear();
                    window.location.href = '/login';
                }
            }
        });
    };

    // Load profile automatically when on /user/profile
    if ($('#profile').length) {
        loadUserProfile(true);
    }

    // Login handler
    $('#Login').click(function () {
        const email = $('#email').val().trim();
        const password = $('#password').val();

        if (!email || !password) {
            showAlert('#alertBox', 'warning', 'Vui lòng nhập đầy đủ email và mật khẩu.');
            return;
        }

        $.ajax({
            type: 'POST',
            url: '/auth/login',
            contentType: 'application/json; charset=utf-8',
            dataType: 'json',
            data: JSON.stringify({ email: email, password: password }),
            success: function (data) {
                localStorage.setItem('token', data.token);
                if (data.refreshToken) {
                    localStorage.setItem('refreshToken', data.refreshToken);
                }
                window.location.href = '/user/profile';
            },
            error: function (xhr) {
                const detail = xhr.responseJSON && (xhr.responseJSON.description || xhr.responseJSON.detail);
                showAlert('#alertBox', 'danger', detail || 'Đăng nhập thất bại. Vui lòng kiểm tra lại thông tin.');
            }
        });
    });

    // Signup handler
    $('#Signup').click(function () {
        const fullName = $('#regFullName').val().trim();
        const email = $('#regEmail').val().trim();
        const password = $('#regPassword').val();

        if (!fullName || !email || !password) {
            showAlert('#alertBox', 'warning', 'Vui lòng nhập đầy đủ thông tin đăng ký.');
            return;
        }

        $.ajax({
            type: 'POST',
            url: '/auth/signup',
            contentType: 'application/json; charset=utf-8',
            dataType: 'json',
            data: JSON.stringify({ fullName: fullName, email: email, password: password }),
            success: function () {
                showAlert('#alertBox', 'success', 'Đăng ký thành công! Bạn có thể đăng nhập ngay.');
                $('#email').val(email);
                $('#login-tab').tab('show');
            },
            error: function (xhr) {
                const detail = xhr.responseJSON && (xhr.responseJSON.detail || xhr.responseJSON.description);
                showAlert('#alertBox', 'danger', detail || 'Đăng ký thất bại.');
            }
        });
    });

    // Manual refresh token button on profile page
    $('#RefreshTokenBtn').click(function () {
        refreshAccessToken()
            .done(function () {
                showAlert('#profileAlert', 'success', 'Đã làm mới Access Token & Refresh Token thành công!');
                loadUserProfile(false);
            })
            .fail(function () {
                showAlert('#profileAlert', 'danger', 'Refresh Token không hợp lệ hoặc đã hết hạn.');
            });
    });

    // Logout handler (Revoke token in MySQL DB before clearing localStorage)
    $('#Logout').click(function () {
        const token = localStorage.getItem('token');
        const refreshToken = localStorage.getItem('refreshToken');

        $.ajax({
            type: 'POST',
            url: '/auth/logout',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshToken: refreshToken }),
            beforeSend: function (xhr) {
                if (token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + token);
                }
            },
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });
});
