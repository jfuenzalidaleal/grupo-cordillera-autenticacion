package com.auth.msautenticacion.security.services;

import com.auth.msautenticacion.models.Role;
import com.auth.msautenticacion.models.User;
import com.auth.msautenticacion.security.services.UserDetailsImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;

import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("UserDetailsImpl - Pruebas Unitarias")
class UserDetailsImplTest {

    private User usuario;

    @BeforeEach
    void setUp() {
        Role rolAdmin = new Role();
        rolAdmin.setName("ROLE_ADMIN");

        Role rolUsuario = new Role();
        rolUsuario.setName("ROLE_USUARIO");

        usuario = new User();
        usuario.setUsername("admin");
        usuario.setEmail("admin@test.cl");
        usuario.setPassword("$2a$10$encriptada");
        usuario.setSucursalId(1L);
        usuario.setRoles(Set.of(rolAdmin, rolUsuario));
    }

    // -------------------------------------------------------
    // build()
    // -------------------------------------------------------

    @Test
    @DisplayName("build() debe mapear correctamente el username")
    void build_debeMapearUsername() {
        UserDetailsImpl details = UserDetailsImpl.build(usuario);
        assertEquals("admin", details.getUsername());
    }

    @Test
    @DisplayName("build() debe mapear correctamente el email")
    void build_debeMapearEmail() {
        UserDetailsImpl details = UserDetailsImpl.build(usuario);
        assertEquals("admin@test.cl", details.getEmail());
    }

    @Test
    @DisplayName("build() debe mapear correctamente el password")
    void build_debeMapearPassword() {
        UserDetailsImpl details = UserDetailsImpl.build(usuario);
        assertEquals("$2a$10$encriptada", details.getPassword());
    }

    @Test
    @DisplayName("build() debe mapear correctamente el sucursalId")
    void build_debeMapearSucursalId() {
        UserDetailsImpl details = UserDetailsImpl.build(usuario);
        assertEquals(1L, details.getSucursalId());
    }

    @Test
    @DisplayName("build() debe mapear correctamente los roles como GrantedAuthorities")
    void build_debeMapearRolesComoAuthorities() {
        UserDetailsImpl details = UserDetailsImpl.build(usuario);
        Collection<? extends GrantedAuthority> authorities = details.getAuthorities();

        assertEquals(2, authorities.size());
        List<String> nombres = authorities.stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        assertTrue(nombres.contains("ROLE_ADMIN"));
        assertTrue(nombres.contains("ROLE_USUARIO"));
    }

    @Test
    @DisplayName("build() con usuario sin roles debe retornar authorities vacías")
    void build_sinRoles_debeRetornarAuthoritiesVacias() {
        usuario.setRoles(new HashSet<>());
        UserDetailsImpl details = UserDetailsImpl.build(usuario);
        assertTrue(details.getAuthorities().isEmpty());
    }

    @Test
    @DisplayName("build() con sucursalId nulo no debe lanzar excepción")
    void build_conSucursalIdNulo_noLanzaExcepcion() {
        usuario.setSucursalId(null);
        assertDoesNotThrow(() -> UserDetailsImpl.build(usuario));
    }

    @Test
    @DisplayName("build() con sucursalId nulo debe retornar null en getSucursalId()")
    void build_conSucursalIdNulo_debeRetornarNullEnGetSucursalId() {
        usuario.setSucursalId(null);
        UserDetailsImpl details = UserDetailsImpl.build(usuario);
        assertNull(details.getSucursalId());
    }

    // -------------------------------------------------------
    // Métodos de estado de la cuenta (siempre true)
    // -------------------------------------------------------

    @Test
    @DisplayName("isAccountNonExpired() debe retornar true")
    void isAccountNonExpired_debeRetornarTrue() {
        assertTrue(UserDetailsImpl.build(usuario).isAccountNonExpired());
    }

    @Test
    @DisplayName("isAccountNonLocked() debe retornar true")
    void isAccountNonLocked_debeRetornarTrue() {
        assertTrue(UserDetailsImpl.build(usuario).isAccountNonLocked());
    }

    @Test
    @DisplayName("isCredentialsNonExpired() debe retornar true")
    void isCredentialsNonExpired_debeRetornarTrue() {
        assertTrue(UserDetailsImpl.build(usuario).isCredentialsNonExpired());
    }

    @Test
    @DisplayName("isEnabled() debe retornar true")
    void isEnabled_debeRetornarTrue() {
        assertTrue(UserDetailsImpl.build(usuario).isEnabled());
    }
}