package com.example.auth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Instant;
import java.util.Map;

/**
 * 示例：前端把 Apple 的 identityToken 传给后端，后端做校验并完成登录/注册。
 */
@RestController
@RequestMapping("/api/auth")
public class AppleLoginController {

    private static final String APPLE_ISSUER = "https://appleid.apple.com";
    private static final String APPLE_JWKS_URL = "https://appleid.apple.com/auth/keys";
    private static final String APPLE_AUDIENCE = "com.your.bundle.id"; // 改成你的 Service ID / Bundle ID

    @PostMapping("/apple")
    public ResponseEntity<?> appleLogin(@RequestBody AppleLoginRequest request) throws Exception {
        JWTClaimsSet claims = verifyAppleIdentityToken(request.identityToken());

        // Apple 首次授权会返回 email；后续可能不返回。sub 才是稳定用户唯一标识。
        String appleSub = claims.getSubject();
        String email = (String) claims.getClaim("email");

        // TODO: 这里接入你自己的用户系统：
        // 1) 按 appleSub 查询用户；没有则创建用户
        // 2) 生成你自己的业务 JWT / Session 返回给前端
        Map<String, Object> result = Map.of(
                "message", "Apple 登录成功",
                "appleSub", appleSub,
                "email", email
        );
        return ResponseEntity.ok(result);
    }

    private JWTClaimsSet verifyAppleIdentityToken(String identityToken)
            throws ParseException, IOException, InterruptedException, JOSEException {

        SignedJWT signedJWT = SignedJWT.parse(identityToken);

        // 1) 读取 JWT Header 里的 kid
        String kid = signedJWT.getHeader().getKeyID();
        if (kid == null) {
            throw new IllegalArgumentException("identityToken 缺少 kid");
        }

        // 2) 拉取 Apple 公钥并找到对应 kid
        JWKSet jwkSet = fetchAppleJwkSet();
        JWK jwk = jwkSet.getKeyByKeyId(kid);
        if (jwk == null) {
            throw new IllegalArgumentException("未找到匹配的 Apple 公钥 kid=" + kid);
        }

        // 3) 校验签名（Apple 为 RS256）
        if (!JWSAlgorithm.RS256.equals(signedJWT.getHeader().getAlgorithm())) {
            throw new IllegalArgumentException("不支持的签名算法: " + signedJWT.getHeader().getAlgorithm());
        }

        RSAPublicKey publicKey = jwk.toRSAKey().toRSAPublicKey();
        boolean signatureValid = signedJWT.verify(new RSASSAVerifier(publicKey));
        if (!signatureValid) {
            throw new IllegalArgumentException("Apple identityToken 签名校验失败");
        }

        // 4) 校验 claims
        JWTClaimsSet claims = signedJWT.getJWTClaimsSet();

        if (!APPLE_ISSUER.equals(claims.getIssuer())) {
            throw new IllegalArgumentException("issuer 非法: " + claims.getIssuer());
        }

        if (!APPLE_AUDIENCE.equals(claims.getAudience().get(0))) {
            throw new IllegalArgumentException("audience 非法: " + claims.getAudience());
        }

        Instant expiresAt = claims.getExpirationTime().toInstant();
        if (Instant.now().isAfter(expiresAt)) {
            throw new IllegalArgumentException("identityToken 已过期");
        }

        return claims;
    }

    private JWKSet fetchAppleJwkSet() throws IOException, InterruptedException, ParseException {
        HttpClient client = HttpClient.newHttpClient();
        HttpRequest request = HttpRequest.newBuilder(URI.create(APPLE_JWKS_URL)).GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() != 200) {
            throw new IllegalStateException("获取 Apple JWK 失败, status=" + response.statusCode());
        }

        return JWKSet.parse(response.body());
    }

    public record AppleLoginRequest(String identityToken) {
    }
}
