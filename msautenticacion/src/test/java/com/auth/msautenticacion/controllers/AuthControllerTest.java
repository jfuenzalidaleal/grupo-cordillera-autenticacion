package com.auth.msautenticacion.controllers;

import com.auth.msautenticacion.dto.LoginRequest;
import com.auth.msautenticacion.dto.SignupRequest;
import com.auth.msautenticacion.models.Role;
import com.auth.msautenticacion.models.User;
import com.auth.msautenticacion.repositories.RoleRepository;
import com.auth.msautenticacion.repositories.UserRepository;
import com.auth.msautenticacion.security.jwt.JwtUtils;
import com.auth.msautenticacion.security.services.UserDetailsImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("AuthController - Pruebas Unitarias")
class AuthControllerTest {

    @Mock
    private AuthenticationManager authenticationManager;

    @Mock
    private UserRepository userRepository;

    @Mock
    private RoleRepository roleRepository;

    @Mock
    private PasswordEncoder encoder;

    @Mock
    private JwtUtils jwtUtils;

    @Mock
    private Authentication authentication;

    @InjectMocks
    private AuthController authController;

    private UserDetailsImpl userDetailsMock;
    private LoginRequest loginRequest;

    @BeforeEach
    void setUp() {
        userDetailsMock = new UserDetailsImpl(
                1L,
                "admin",
                "admin@test.cl",
                "$2a$10$encriptada",
                1L,
                List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))
        );

        loginRequest = new LoginRequest();
        loginRequest.setUsername("elias.admin");
        loginRequest.setPassword("12345");
    }

    // -------------------------------------------------------
    // POST /api/auth/login
    // -------------------------------------------------------

    @Test
    @DisplayName("login() con credenciales válidas debe retornar HTTP 200")
    void login_credencialesValidas_retorna200() {
        when(authenticationManager.authenticate(any())).thenReturn(authentication);
        when(authentication.getPrincipal()).thenReturn(userDetailsMock);
        when(jwtUtils.generateJwtToken(anyString(), anyList(), anyLong()))
                .thenReturn("token.jwt.generado");

        ResponseEntity<?> response = authController.authenticateUser(loginRequest);

        assertEquals(HttpStatus.OK, response.getStatusCode());
    }

    @Test
    @DisplayName("login() debe retornar un token JWT en el cuerpo de la respuesta")
    void login_debeRetornarToken() {
        when(authenticationManager.authenticate(any())).thenReturn(authentication);
        when(authentication.getPrincipal()).thenReturn(userDetailsMock);
        when(jwtUtils.generateJwtToken(anyString(), anyList(), anyLong()))
                .thenReturn("token.jwt.generado");

        ResponseEntity<?> response = authController.authenticateUser(loginRequest);

        assertNotNull(response.getBody());
        // Casteamos al tipo real para acceder al token directamente
        com.auth.msautenticacion.dto.JwtResponse jwtResponse =
                (com.auth.msautenticacion.dto.JwtResponse) response.getBody();
        assertEquals("token.jwt.generado", jwtResponse.getToken());
    }

    @Test
    @DisplayName("login() debe llamar al AuthenticationManager con las credenciales correctas")
    void login_debeLlamarAuthenticationManagerConCredencialesCorrectas() {
        when(authenticationManager.authenticate(any())).thenReturn(authentication);
        when(authentication.getPrincipal()).thenReturn(userDetailsMock);
        when(jwtUtils.generateJwtToken(anyString(), anyList(), anyLong()))
                .thenReturn("token.jwt.generado");

        authController.authenticateUser(loginRequest);

        verify(authenticationManager).authenticate(
                argThat(token ->
                        token instanceof UsernamePasswordAuthenticationToken &&
                                token.getPrincipal().equals("admin")
                )
        );
    }

    @Test
    @DisplayName("login() con credenciales incorrectas debe propagar excepción")
    void login_credencialesIncorrectas_propagaExcepcion() {
        when(authenticationManager.authenticate(any()))
                .thenThrow(new BadCredentialsException("Credenciales inválidas"));

        assertThrows(BadCredentialsException.class,
                () -> authController.authenticateUser(loginRequest));
    }

    // -------------------------------------------------------
    // POST /api/auth/register
    // -------------------------------------------------------

    @Test
    @DisplayName("register() con datos válidos y rol ADMIN debe retornar HTTP 200")
    void register_datosValidos_retorna200() {
        SignupRequest request = crearSignupRequest("nuevo", "nuevo@test.cl", "pass", Set.of("admin"), 2L);

        when(userRepository.existsByUsername("nuevo")).thenReturn(false);
        when(userRepository.existsByEmail("nuevo@test.cl")).thenReturn(false);
        when(encoder.encode("pass")).thenReturn("$2a$encoded");

        Role rolAdmin = new Role();
        rolAdmin.setName("ROLE_ADMIN");
        when(roleRepository.findByName("ROLE_ADMIN")).thenReturn(Optional.of(rolAdmin));

        ResponseEntity<?> response = authController.registerUser(request);

        assertEquals(HttpStatus.OK, response.getStatusCode());
    }

    @Test
    @DisplayName("register() con username duplicado debe retornar HTTP 400")
    void register_usernameDuplicado_retorna400() {
        SignupRequest request = crearSignupRequest("admin", "otro@test.cl", "pass", null, 1L);

        when(userRepository.existsByUsername("admin")).thenReturn(true);

        ResponseEntity<?> response = authController.registerUser(request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertTrue(response.getBody().toString().contains("usuario"));
    }

    @Test
    @DisplayName("register() con email duplicado debe retornar HTTP 400")
    void register_emailDuplicado_retorna400() {
        SignupRequest request = crearSignupRequest("nuevo", "admin@test.cl", "pass", null, 1L);

        when(userRepository.existsByUsername("nuevo")).thenReturn(false);
        when(userRepository.existsByEmail("admin@test.cl")).thenReturn(true);

        ResponseEntity<?> response = authController.registerUser(request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertTrue(response.getBody().toString().contains("correo"));
    }

    @Test
    @DisplayName("register() sin roles debe asignar ROLE_USUARIO por defecto")
    void register_sinRoles_asignaRoleUsuario() {
        SignupRequest request = crearSignupRequest("nuevo", "nuevo@test.cl", "pass", null, 1L);

        when(userRepository.existsByUsername("nuevo")).thenReturn(false);
        when(userRepository.existsByEmail("nuevo@test.cl")).thenReturn(false);
        when(encoder.encode("pass")).thenReturn("$2a$encoded");

        Role rolUsuario = new Role();
        rolUsuario.setName("ROLE_USUARIO");
        when(roleRepository.findByName("ROLE_USUARIO")).thenReturn(Optional.of(rolUsuario));

        authController.registerUser(request);

        verify(roleRepository).findByName("ROLE_USUARIO");
    }

    @Test
    @DisplayName("register() con rol 'gerente' debe asignar ROLE_GERENTE")
    void register_rolGerente_asignaRoleGerente() {
        SignupRequest request = crearSignupRequest("gerente1", "gerente@test.cl", "pass", Set.of("gerente"), 3L);

        when(userRepository.existsByUsername("gerente1")).thenReturn(false);
        when(userRepository.existsByEmail("gerente@test.cl")).thenReturn(false);
        when(encoder.encode("pass")).thenReturn("$2a$encoded");

        Role rolGerente = new Role();
        rolGerente.setName("ROLE_GERENTE");
        when(roleRepository.findByName("ROLE_GERENTE")).thenReturn(Optional.of(rolGerente));

        authController.registerUser(request);

        verify(roleRepository).findByName("ROLE_GERENTE");
    }

    @Test
    @DisplayName("register() con rol inválido debe lanzar RuntimeException")
    void register_rolInvalido_lanzaRuntimeException() {
        SignupRequest request = crearSignupRequest("nuevo", "nuevo@test.cl", "pass", Set.of("superheroe"), 1L);

        when(userRepository.existsByUsername("nuevo")).thenReturn(false);
        when(userRepository.existsByEmail("nuevo@test.cl")).thenReturn(false);
        when(encoder.encode("pass")).thenReturn("$2a$encoded");

        assertThrows(RuntimeException.class, () -> authController.registerUser(request));
    }

    @Test
    @DisplayName("register() debe encriptar la contraseña antes de guardar")
    void register_debeEncriptarPassword() {
        SignupRequest request = crearSignupRequest("nuevo", "nuevo@test.cl", "pass123", null, 1L);

        when(userRepository.existsByUsername("nuevo")).thenReturn(false);
        when(userRepository.existsByEmail("nuevo@test.cl")).thenReturn(false);
        when(encoder.encode("pass123")).thenReturn("$2a$encoded");

        Role rolUsuario = new Role();
        rolUsuario.setName("ROLE_USUARIO");
        when(roleRepository.findByName("ROLE_USUARIO")).thenReturn(Optional.of(rolUsuario));

        authController.registerUser(request);

        verify(encoder).encode("pass123");
    }

    @Test
    @DisplayName("register() debe guardar el usuario en el repositorio")
    void register_debeGuardarUsuario() {
        SignupRequest request = crearSignupRequest("nuevo", "nuevo@test.cl", "pass", null, 1L);

        when(userRepository.existsByUsername("nuevo")).thenReturn(false);
        when(userRepository.existsByEmail("nuevo@test.cl")).thenReturn(false);
        when(encoder.encode("pass")).thenReturn("$2a$encoded");

        Role rolUsuario = new Role();
        rolUsuario.setName("ROLE_USUARIO");
        when(roleRepository.findByName("ROLE_USUARIO")).thenReturn(Optional.of(rolUsuario));

        authController.registerUser(request);

        verify(userRepository).save(any(User.class));
    }

    // -------------------------------------------------------
    // Helper
    // -------------------------------------------------------

    private SignupRequest crearSignupRequest(String username, String email,
                                             String password, Set<String> roles, Long sucursalId) {
        SignupRequest req = new SignupRequest();
        req.setUsername(username);
        req.setEmail(email);
        req.setPassword(password);
        req.setRoles(roles);
        req.setSucursalId(sucursalId);
        return req;
    }
}