package com.auth.msautenticacion.security.jwt;

import com.auth.msautenticacion.security.services.UserDetailsImpl;
import com.auth.msautenticacion.security.services.UserDetailsServiceImpl;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("AuthTokenFilter - Pruebas Unitarias")
class AuthTokenFilterTest {

    @Mock
    private JwtUtils jwtUtils;

    @Mock
    private UserDetailsServiceImpl userDetailsService;

    @Mock
    private HttpServletRequest request;

    @Mock
    private HttpServletResponse response;

    @Mock
    private FilterChain filterChain;

    @InjectMocks
    private AuthTokenFilter authTokenFilter;

    private UserDetailsImpl userDetailsMock;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();

        userDetailsMock = new UserDetailsImpl(
                1L, "admin", "admin@test.cl", "encriptada", 1L,
                List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))
        );

        // Inyectar los mocks en los campos @Autowired del filtro
        ReflectionTestUtils.setField(authTokenFilter, "jwtUtils", jwtUtils);
        ReflectionTestUtils.setField(authTokenFilter, "userDetailsService", userDetailsService);
    }

    @Test
    @DisplayName("Con token válido debe autenticar al usuario en el SecurityContext")
    void doFilter_tokenValido_autenticaUsuario() throws Exception {
        when(request.getHeader("Authorization")).thenReturn("Bearer token.valido.jwt");
        when(jwtUtils.validateJwtToken("token.valido.jwt")).thenReturn(true);
        when(jwtUtils.getUserNameFromJwtToken("token.valido.jwt")).thenReturn("admin");
        when(userDetailsService.loadUserByUsername("admin")).thenReturn(userDetailsMock);

        authTokenFilter.doFilterInternal(request, response, filterChain);

        assertNotNull(SecurityContextHolder.getContext().getAuthentication());
        assertEquals("admin",
                SecurityContextHolder.getContext().getAuthentication().getName());
    }

    @Test
    @DisplayName("Con token válido debe continuar la cadena de filtros")
    void doFilter_tokenValido_continuaFilterChain() throws Exception {
        when(request.getHeader("Authorization")).thenReturn("Bearer token.valido.jwt");
        when(jwtUtils.validateJwtToken("token.valido.jwt")).thenReturn(true);
        when(jwtUtils.getUserNameFromJwtToken("token.valido.jwt")).thenReturn("admin");
        when(userDetailsService.loadUserByUsername("admin")).thenReturn(userDetailsMock);

        authTokenFilter.doFilterInternal(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
    }

    @Test
    @DisplayName("Sin cabecera Authorization no debe autenticar ningún usuario")
    void doFilter_sinCabeceraAuthorization_noAutentica() throws Exception {
        when(request.getHeader("Authorization")).thenReturn(null);

        authTokenFilter.doFilterInternal(request, response, filterChain);

        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verify(filterChain).doFilter(request, response);
    }

    @Test
    @DisplayName("Con token inválido no debe autenticar al usuario")
    void doFilter_tokenInvalido_noAutentica() throws Exception {
        when(request.getHeader("Authorization")).thenReturn("Bearer token.invalido");
        when(jwtUtils.validateJwtToken("token.invalido")).thenReturn(false);

        authTokenFilter.doFilterInternal(request, response, filterChain);

        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verify(filterChain).doFilter(request, response);
    }

    @Test
    @DisplayName("Con cabecera que no empieza con 'Bearer ' no debe procesar el token")
    void doFilter_cabeceraInvalidaSinBearer_noAutentica() throws Exception {
        when(request.getHeader("Authorization")).thenReturn("Basic dXNlcjpwYXNz");

        authTokenFilter.doFilterInternal(request, response, filterChain);

        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verify(jwtUtils, never()).validateJwtToken(anyString());
    }

    @Test
    @DisplayName("Con excepción durante validación debe continuar la cadena de filtros sin fallar")
    void doFilter_excepcionEnValidacion_continuaFilterChain() throws Exception {
        when(request.getHeader("Authorization")).thenReturn("Bearer token.roto");
        when(jwtUtils.validateJwtToken("token.roto")).thenThrow(new RuntimeException("Error inesperado"));

        assertDoesNotThrow(() ->
                authTokenFilter.doFilterInternal(request, response, filterChain)
        );

        verify(filterChain).doFilter(request, response);
    }
}