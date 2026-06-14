package com.auth.msautenticacion.security.jwt;


import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("JwtUtils - Pruebas Unitarias")
class JwtUtilsTest {

    private JwtUtils jwtUtils;

    // Secreto de al menos 256 bits (32 caracteres) requerido por HS256
    private static final String SECRET = "clave-super-secreta-de-prueba-12345678";
    private static final int EXPIRATION_MS = 3600000; // 1 hora

    @BeforeEach
    void setUp() {
        jwtUtils = new JwtUtils();
        ReflectionTestUtils.setField(jwtUtils, "jwtSecret", SECRET);
        ReflectionTestUtils.setField(jwtUtils, "jwtExpirationMs", EXPIRATION_MS);
    }

    // -------------------------------------------------------
    // generateJwtToken
    // -------------------------------------------------------

    @Test
    @DisplayName("Debe generar un token JWT no nulo y no vacío")
    void generateJwtToken_debeRetornarTokenNoNulo() {
        String token = jwtUtils.generateJwtToken("usuario1", List.of("ROLE_ADMIN"), 1L);
        assertNotNull(token);
        assertFalse(token.isBlank());
    }

    @Test
    @DisplayName("El token generado debe tener formato JWT (3 partes separadas por '.')")
    void generateJwtToken_debeRetornarFormatoJWT() {
        String token = jwtUtils.generateJwtToken("usuario1", List.of("ROLE_USUARIO"), 2L);
        String[] partes = token.split("\\.");
        assertEquals(3, partes.length, "Un JWT debe tener exactamente 3 partes: header.payload.signature");
    }

    @Test
    @DisplayName("Debe generar tokens distintos para usuarios diferentes")
    void generateJwtToken_usuariosDiferentesGeneranTokensDiferentes() {
        String token1 = jwtUtils.generateJwtToken("usuario1", List.of("ROLE_ADMIN"), 1L);
        String token2 = jwtUtils.generateJwtToken("usuario2", List.of("ROLE_ADMIN"), 1L);
        assertNotEquals(token1, token2);
    }

    @Test
    @DisplayName("Debe generar token con lista de roles vacía sin lanzar excepción")
    void generateJwtToken_conRolesVaciosNoLanzaExcepcion() {
        assertDoesNotThrow(() ->
                jwtUtils.generateJwtToken("usuario1", List.of(), null)
        );
    }

    // -------------------------------------------------------
    // getUserNameFromJwtToken
    // -------------------------------------------------------

    @Test
    @DisplayName("Debe extraer correctamente el username del token")
    void getUserNameFromJwtToken_debeRetornarUsernameCorrect() {
        String username = "juan.perez";
        String token = jwtUtils.generateJwtToken(username, List.of("ROLE_GERENTE"), 5L);

        String resultado = jwtUtils.getUserNameFromJwtToken(token);

        assertEquals(username, resultado);
    }

    @Test
    @DisplayName("Debe extraer username con caracteres especiales")
    void getUserNameFromJwtToken_conCaracteresEspeciales() {
        String username = "user@correo.cl";
        String token = jwtUtils.generateJwtToken(username, List.of("ROLE_USUARIO"), 3L);

        assertEquals(username, jwtUtils.getUserNameFromJwtToken(token));
    }

    // -------------------------------------------------------
    // validateJwtToken
    // -------------------------------------------------------

    @Test
    @DisplayName("Debe validar como true un token recién generado")
    void validateJwtToken_tokenValido_retornaTrue() {
        String token = jwtUtils.generateJwtToken("usuario1", List.of("ROLE_ADMIN"), 1L);
        assertTrue(jwtUtils.validateJwtToken(token));
    }

    @Test
    @DisplayName("Debe validar como false un token con firma alterada")
    void validateJwtToken_tokenConFirmaAlterada_retornaFalse() {
        String token = jwtUtils.generateJwtToken("usuario1", List.of("ROLE_ADMIN"), 1L);
        // Alterar el último carácter de la firma
        String tokenManipulado = token.substring(0, token.length() - 1) + "X";

        assertFalse(jwtUtils.validateJwtToken(tokenManipulado));
    }

    @Test
    @DisplayName("Debe validar como false un token completamente inválido")
    void validateJwtToken_tokenInvalido_retornaFalse() {
        assertFalse(jwtUtils.validateJwtToken("esto.no.esuntoken"));
    }

    @Test
    @DisplayName("Debe validar como false una cadena vacía")
    void validateJwtToken_cadenaVacia_retornaFalse() {
        assertFalse(jwtUtils.validateJwtToken(""));
    }

    @Test
    @DisplayName("Debe validar como false un token nulo")
    void validateJwtToken_tokenNulo_retornaFalse() {
        assertFalse(jwtUtils.validateJwtToken(null));
    }

    @Test
    @DisplayName("Debe validar como false un token expirado")
    void validateJwtToken_tokenExpirado_retornaFalse() {
        // Crear una instancia con expiración de -1ms (ya expirado al generarlo)
        JwtUtils jwtUtilsExpirado = new JwtUtils();
        ReflectionTestUtils.setField(jwtUtilsExpirado, "jwtSecret", SECRET);
        ReflectionTestUtils.setField(jwtUtilsExpirado, "jwtExpirationMs", -1);

        String tokenExpirado = jwtUtilsExpirado.generateJwtToken("usuario1", List.of("ROLE_ADMIN"), 1L);

        assertFalse(jwtUtils.validateJwtToken(tokenExpirado));
    }

    @Test
    @DisplayName("Token generado con otro secreto debe ser inválido")
    void validateJwtToken_tokenConSecretoDiferente_retornaFalse() {
        JwtUtils otroJwtUtils = new JwtUtils();
        ReflectionTestUtils.setField(otroJwtUtils, "jwtSecret", "otro-secreto-completamente-diferente-xyz");
        ReflectionTestUtils.setField(otroJwtUtils, "jwtExpirationMs", EXPIRATION_MS);

        String tokenAjeno = otroJwtUtils.generateJwtToken("usuario1", List.of("ROLE_ADMIN"), 1L);

        assertFalse(jwtUtils.validateJwtToken(tokenAjeno));
    }
}