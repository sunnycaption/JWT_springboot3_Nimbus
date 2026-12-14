package vn.iotstar.exception;

import com.nimbusds.jose.JOSEException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.text.ParseException;

@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(BadCredentialsException.class)
    public ProblemDetail handleBadCredentials(BadCredentialsException exception) {
        return createProblemDetail(
                HttpStatus.UNAUTHORIZED,
                exception.getMessage(),
                "The username or password is incorrect"
        );
    }

    @ExceptionHandler(AccountStatusException.class)
    public ProblemDetail handleAccountStatus(AccountStatusException exception) {
        return createProblemDetail(
                HttpStatus.FORBIDDEN,
                exception.getMessage(),
                "The account is locked"
        );
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ProblemDetail handleAccessDenied(AccessDeniedException exception) {
        return createProblemDetail(
                HttpStatus.FORBIDDEN,
                exception.getMessage(),
                "You are not authorized to access this resource"
        );
    }

    @ExceptionHandler({JOSEException.class, ParseException.class})
    public ProblemDetail handleNimbusJwtException(Exception exception) {
        return createProblemDetail(
                HttpStatus.UNAUTHORIZED,
                exception.getMessage(),
                "The JWT signature or format is invalid"
        );
    }

    @ExceptionHandler(TokenException.class)
    public ProblemDetail handleTokenException(TokenException exception) {
        return createProblemDetail(
                HttpStatus.UNAUTHORIZED,
                exception.getMessage(),
                "The JWT token is expired, revoked, or invalid"
        );
    }

    @ExceptionHandler(AuthenticationException.class)
    public ProblemDetail handleAuthenticationException(AuthenticationException exception) {
        return createProblemDetail(
                HttpStatus.UNAUTHORIZED,
                exception.getMessage(),
                "Authentication is required to access this resource"
        );
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ProblemDetail handleIllegalArgument(IllegalArgumentException exception) {
        return createProblemDetail(
                HttpStatus.BAD_REQUEST,
                exception.getMessage(),
                "Invalid request data"
        );
    }

    @ExceptionHandler(Exception.class)
    public ProblemDetail handleGeneralException(Exception exception) {
        return createProblemDetail(
                HttpStatus.INTERNAL_SERVER_ERROR,
                exception.getMessage(),
                "Unknown internal server error."
        );
    }

    private ProblemDetail createProblemDetail(HttpStatusCode status, String message, String description) {
        ProblemDetail detail = ProblemDetail.forStatusAndDetail(status, message);
        detail.setProperty("description", description);
        return detail;
    }
}
