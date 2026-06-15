# 🔐 Microservicio de Autenticación - Grupo Cordillera

## 📋 Descripción

El Microservicio de Autenticación forma parte de la arquitectura de microservicios del proyecto **Grupo Cordillera**. Su propósito es gestionar la autenticación y autorización de usuarios mediante el uso de **JSON Web Tokens (JWT)** y mecanismos de seguridad proporcionados por Spring Security.

Este servicio permite validar credenciales, registrar nuevos usuarios, administrar roles y proteger recursos mediante autorización basada en permisos.

---

## 🎯 Objetivos

* Centralizar la autenticación de usuarios del sistema.
* Garantizar la seguridad de los recursos mediante JWT.
* Gestionar usuarios y roles de forma segura.
* Proporcionar una API REST documentada mediante Swagger/OpenAPI.
* Facilitar la integración con otros microservicios y aplicaciones cliente.

---

## 🚀 Tecnologías Utilizadas

* Java
* Spring Boot
* Spring Security
* JWT (JSON Web Token)
* Spring Data JPA
* PostgreSQL
* Maven
* Swagger / OpenAPI
* Git
* GitHub

---

## 🏗️ Arquitectura del Proyecto

El proyecto está organizado utilizando una arquitectura por capas para mantener una correcta separación de responsabilidades.

```text
src/main/java
│
├── controllers
├── dto
├── models
├── repositories
├── security
│   ├── jwt
│   └── services
├── config
└── MsAutenticacionApplication
```

### Componentes Principales

| Componente   | Descripción                                                               |
| ------------ | ------------------------------------------------------------------------- |
| Controllers  | Exponen los endpoints REST del sistema.                                   |
| DTOs         | Objetos utilizados para el intercambio de datos entre cliente y servidor. |
| Models       | Entidades del dominio del sistema.                                        |
| Repositories | Acceso y persistencia de datos.                                           |
| Security     | Configuración de Spring Security y JWT.                                   |
| Swagger      | Documentación interactiva de la API.                                      |

---

## 🔑 Funcionalidades Implementadas

* Autenticación de usuarios mediante usuario y contraseña.
* Generación de tokens JWT.
* Registro de nuevos usuarios.
* Gestión de roles de usuario.
* Consulta de usuarios registrados.
* Protección de endpoints mediante Spring Security.
* Documentación automática mediante Swagger/OpenAPI.

---

## 🔄 Flujo de Autenticación

1. El usuario envía sus credenciales al endpoint de inicio de sesión.
2. Spring Security valida las credenciales recibidas.
3. Si las credenciales son válidas, el sistema genera un token JWT.
4. El cliente almacena el token recibido.
5. Las solicitudes a endpoints protegidos deben incluir el token JWT.
6. El sistema valida el token antes de permitir el acceso a los recursos solicitados.

---

## 📌 Endpoints Disponibles

### Iniciar Sesión

```http
POST /api/auth/login
```

Permite autenticar un usuario y obtener un token JWT.

### Registrar Usuario

```http
POST /api/auth/register
```

Permite registrar nuevos usuarios dentro del sistema.

### Listar Usuarios

```http
GET /api/auth/users
```

Obtiene la lista de usuarios registrados.

---

## 🔒 Seguridad

El microservicio utiliza Spring Security y JWT para proteger los recursos del sistema.

Los endpoints protegidos requieren el envío de un token válido mediante el encabezado:

```http
Authorization: Bearer <token>
```

Además, se implementa control de acceso basado en roles utilizando anotaciones como:

```java
@PreAuthorize("hasRole('ADMIN')")
```

---

## 📖 Documentación Swagger

La documentación interactiva de la API se encuentra disponible mediante Swagger/OpenAPI.

### Interfaz Swagger

```text
http://localhost:8091/swagger-ui/index.html
```

### Especificación OpenAPI

```text
http://localhost:8091/v3/api-docs
```

Swagger permite visualizar, probar y documentar los endpoints disponibles del microservicio.

---

## ⚙️ Requisitos

Para ejecutar el proyecto es necesario contar con:

* Java JDK
* IntelliJ IDEA
* MySQL
* Conexión a la base de datos configurada
* Dependencias Maven descargadas por IntelliJ

---

## ▶️ Ejecución del Proyecto

1. Clonar el repositorio desde GitHub.
2. Abrir el proyecto utilizando IntelliJ IDEA.
3. Configurar la conexión a la base de datos en el archivo `application.properties`.
4. Esperar a que IntelliJ descargue automáticamente las dependencias Maven.
5. Ejecutar la clase principal:

```text
MsAutenticacionApplication.java
```

6. Verificar que la aplicación inicie correctamente.

Una vez iniciada la aplicación, el microservicio estará disponible en el puerto configurado para el proyecto.

---

## 🗄️ Configuración de Base de Datos

La configuración de conexión se encuentra en:

```text
src/main/resources/application.properties
```

Ejemplo:

```properties
spring.datasource.url=jdbc:postgresql://localhost:5432/auth_db
spring.datasource.username=ejemplo
spring.datasource.password=12345
```

---

## 🧪 Pruebas

Se desarrollaron pruebas unitarias para validar el correcto funcionamiento de los componentes principales del sistema.

Las pruebas permiten verificar:

* Funcionamiento de servicios.
* Validaciones de negocio.
* Comportamiento esperado de los controladores.
* Estabilidad del sistema ante cambios futuros.

---

## 📈 Características Implementadas

* ✅ Autenticación JWT
* ✅ Registro de usuarios
* ✅ Gestión de roles
* ✅ Protección de endpoints
* ✅ Integración con MySQL
* ✅ Spring Security
* ✅ Swagger/OpenAPI
* ✅ Pruebas unitarias
* ✅ Arquitectura por capas

---

## 👥 Equipo de Desarrollo

Proyecto desarrollado para Grupo Cordillera.

**Integrantes:**

* Gabriel Cuevas
* Fabián Armijo
* Joaquín Fuenzalida
* Elías Léon

---


