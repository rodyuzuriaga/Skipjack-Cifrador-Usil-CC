# 🔐 Cifrador de Bloques SKIPJACK - Aplicación Web

Implementación completa del **cifrado de bloques SKIPJACK** con una interfaz web moderna construida con Streamlit y MongoDB Atlas.

## 📋 Descripción General

Este proyecto implementa el algoritmo SKIPJACK según la especificación oficial de la NSA:

- **Tamaño de bloque**: 64 bits
- **Tamaño de clave**: 80 bits (20 caracteres hexadecimales)
- **Rondas**: 32 (transformaciones alternadas Regla A y Regla B)
- **S-box**: Tabla-F oficial de la NSA (tabla de permutación de 256 bytes)

## 🚀 Características

- ✅ Implementación completa del cifrado SKIPJACK basada en especificación NSA
- ✅ Interfaz de cifrado/descifrado basada en web
- ✅ Integración con MongoDB Atlas para almacenamiento seguro
- ✅ Sistema de ID único de cifrado (formato SKIP-XXXX)
- ✅ Hash SHA-256 de claves para verificación
- ✅ Sin almacenamiento de texto plano - solo datos cifrados

## 📦 Instalación

```bash
# Instalar dependencias
pip install -r requirements.txt

# Configurar variables de entorno
# Crear un archivo .env con:
# MONGODB_URI=tu_cadena_de_conexion_mongodb_atlas
# MONGODB_DB=cifrador_db

# Ejecutar la aplicación
streamlit run app.py
```

## 🔧 Uso

**Cifrado:**

1. Ingresa el texto a cifrar
2. Proporciona una clave hexadecimal de 20 caracteres (o genera una)
3. Haz clic en "Cifrar Ahora"
4. Guarda el ID **SKIP-XXXX** para descifrar más tarde

**Descifrado:**

1. Ingresa tu ID **SKIP-XXXX**
2. Proporciona la misma clave usada para cifrar
3. Haz clic en "Descifrar Ahora"
4. Visualiza el texto original

## 📚 Detalles de Implementación

Este pull request añade una implementación completa del cifrado de bloques SKIPJACK al código base, junto con el vector de prueba oficial de la NSA para validación. Los cambios introducen la lógica del cifrado, S-box, transformaciones de ronda y pruebas de verificación.

### Implementación del Cifrado de Bloques SKIPJACK

**`skipjack_block_cipher.py`** - Implementación del núcleo del cifrado:

- Clase `SkipJack` que implementa el algoritmo SKIPJACK de bloque de 64 bits, clave de 80 bits y 32 rondas según la especificación NSA
- S-box oficial (Tabla-F) con tabla de permutación de 256 bytes
- Funciones de ronda Regla A y Regla B con transformaciones apropiadas de palabras
- Función de permutación G (red Feistel de 4 rondas con sustitución Tabla-F)
- Métodos `encrypt()` y `decrypt()` para operaciones de bloques
- Funciones auxiliares `encrypt_text()` y `decrypt_text()` con padding PKCS#7

### Pruebas y Validación

Verificado usando el vector de prueba oficial de la NSA:

```text
Texto plano:  0x33221100DDCCBBAA
Clave:        0x00998877665544332211
Texto cifrado: 0x2587CAE27A12D300 ✓
```

### Arquitectura

**Proceso de Cifrado:**

```text
Texto plano (64 bits) → Dividir en w1, w2, w3, w4 (palabras de 16 bits)
↓
Rondas 1-8:   Transformaciones Regla A
Rondas 9-16:  Transformaciones Regla B
Rondas 17-24: Transformaciones Regla A
Rondas 25-32: Transformaciones Regla B
↓
Concatenar w1||w2||w3||w4 → Texto cifrado (64 bits)
```

**Permutación G:**

- Estructura Feistel de 4 rondas
- Sustitución de bytes con Tabla-F en cada paso
- XOR con bytes de clave rotativos (programación circular de clave)

## 🛡️ Nota de Seguridad

SKIPJACK es un algoritmo desclasificado de la NSA (1998) y se considera criptográficamente débil según estándares modernos. Esta implementación es solo para **propósitos educativos e históricos**. No usar para aplicaciones de seguridad en producción.

## 📄 Referencias

- [Especificación SKIPJACK de la NSA (PDF Oficial)](https://csrc.nist.gov/csrc/media/projects/cryptographic-algorithm-validation-program/documents/skipjack/skipjack.pdf)
- Algoritmo original diseñado por la NSA en 1993
- Usado en tarjetas de cifrado Fortezza

---

**Implementa el cifrado de bloques SKIPJACK según la especificación de la NSA, incluyendo la Tabla-F, estructura de rondas y permutación G. Añade verificación usando el vector de prueba oficial de la NSA para asegurar una salida de cifrado correcta.**
