package com.auth.msautenticacion.security.services;

import com.auth.msautenticacion.models.Role;
import com.auth.msautenticacion.models.User;
import com.auth.msautenticacion.repositories.UserRepository;
import com.auth.msautenticacion.security.services.UserDetailsServiceImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("UserDetailsServiceImpl - Pruebas Unitarias")
class UserDetailsServiceImplTest {

    @Mock
    private UserRepository userRepository;

    @InjectMocks
    private UserDetailsServiceImpl userDetailsService;

    private User usuarioMock;

    @BeforeEach
    void setUp() {
        Role rol = new Role();
        rol.setName("ROLE_ADMIN");

        usuarioMock = new User();
        usuarioMock.setUsername("admin");
        usuarioMock.setEmail("admin@test.cl");
        usuarioMock.setPassword("$2a$10$encriptada");
        usuarioMock.setSucursalId(1L);
        usuarioMock.setRoles(Set.of(rol));
    }

    @Test
    @DisplayName("loadUserByUsername() debe retornar UserDetails cuando el usuario existe")
    void loadUserByUsername_usuarioExistente_retornaUserDetails() {
        when(userRepository.findByUsername("admin")).thenReturn(Optional.of(usuarioMock));

        UserDetails resultado = userDetailsService.loadUserByUsername("admin");

        assertNotNull(resultado);
        assertEquals("admin", resultado.getUsername());
    }

    @Test
    @DisplayName("loadUserByUsername() debe retornar las authorities del usuario")
    void loadUserByUsername_debeMapearRolesCorrectamente() {
        when(userRepository.findByUsername("admin")).thenReturn(Optional.of(usuarioMock));

        UserDetails resultado = userDetailsService.loadUserByUsername("admin");

        assertFalse(resultado.getAuthorities().isEmpty());
        assertTrue(resultado.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN")));
    }

    @Test
    @DisplayName("loadUserByUsername() debe lanzar UsernameNotFoundException cuando el usuario no existe")
    void loadUserByUsername_usuarioInexistente_lanzaExcepcion() {
        when(userRepository.findByUsername("fantasma")).thenReturn(Optional.empty());

        UsernameNotFoundException ex = assertThrows(
                UsernameNotFoundException.class,
                () -> userDetailsService.loadUserByUsername("fantasma")
        );

        assertTrue(ex.getMessage().contains("fantasma"));
    }

    @Test
    @DisplayName("loadUserByUsername() debe llamar al repositorio exactamente una vez")
    void loadUserByUsername_llamaAlRepositorioUnaVez() {
        when(userRepository.findByUsername("admin")).thenReturn(Optional.of(usuarioMock));

        userDetailsService.loadUserByUsername("admin");

        verify(userRepository, times(1)).findByUsername("admin");
    }

    @Test
    @DisplayName("loadUserByUsername() no debe llamar al repositorio con username diferente al solicitado")
    void loadUserByUsername_noLlamaConUsernameDistinto() {
        when(userRepository.findByUsername("admin")).thenReturn(Optional.of(usuarioMock));

        userDetailsService.loadUserByUsername("admin");

        verify(userRepository, never()).findByUsername("otro-usuario");
    }
}