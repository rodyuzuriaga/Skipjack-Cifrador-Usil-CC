#!/usr/bin/env python3
"""
SKIPJACK - Implementación directa del paper oficial de la NSA
Referencia: https://csrc.nist.gov/csrc/media/projects/cryptographic-algorithm-validation-program/documents/skipjack/skipjack.pdf

SKIPJACK es un cifrado de bloques de 64 bits con clave de 80 bits diseñado por la NSA.
Fue clasificado hasta 1998 cuando fue desclasificado y su diseño se hizo público.

ESTRUCTURA GENERAL (Sección B del paper):
- Bloque: 64 bits dividido en 4 palabras de 16 bits [w1, w2, w3, w4]
- Clave: 80 bits = 10 bytes [key[0], key[1], ..., key[9]]
- Rondas: 32 rondas totales
  * Rondas 1-8: Regla A
  * Rondas 9-16: Regla B
  * Rondas 17-24: Regla A
  * Rondas 25-32: Regla B
- F-table: S-box de 8→8 bits (256 valores predefinidos por la NSA)
- Función G: Función de permutación que usa la F-table (4 pasos Feistel)
"""

class SkipJack:
    """
    Clase principal que implementa el cifrado SKIPJACK según el paper oficial.
    
    El cifrado opera sobre 4 palabras de 16 bits (w1, w2, w3, w4) que forman
    un bloque de 64 bits total.
    """
    
    def __init__(self):
        """
        Constructor: inicializa la F-table (S-box) y las 4 palabras de 16 bits.
        
        Paper Sección B: "The F-table is a permutation on 8-bit values"
        """
        # F-table: S-box de 8→8 bits definida por la NSA (256 valores)
        # Esta tabla proporciona la no-linealidad del cifrado
        self.F = []
        self.defineF()  # Llena la F-table con los 256 valores oficiales
        
        # w1, w2, w3, w4: Las 4 palabras de 16 bits que forman el bloque de 64 bits
        # Paper: "The 64-bit block is divided into four 16-bit words"
        self.w1 = 0  # Palabra 1 (bits 63-48 del bloque completo)
        self.w2 = 0  # Palabra 2 (bits 47-32)
        self.w3 = 0  # Palabra 3 (bits 31-16)
        self.w4 = 0  # Palabra 4 (bits 15-0)


    def encrypt(self, plaintext, key):
        """
        Función de ENCRIPTACIÓN principal.
        
        Paper Sección B.1: "Encryption"
        
        Args:
            plaintext: Entero de 64 bits a cifrar
            key: Lista de 10 bytes (80 bits total) = clave de cifrado
        
        Returns:
            Entero de 64 bits (ciphertext)
        
        PROCESO (Paper):
        1. Dividir plaintext en 4 palabras de 16 bits: w1, w2, w3, w4
        2. Aplicar 32 rondas:
           - Rondas 1-8: Regla A
           - Rondas 9-16: Regla B
           - Rondas 17-24: Regla A
           - Rondas 25-32: Regla B
        3. Concatenar w1||w2||w3||w4 para formar el ciphertext
        """
        # PASO 1: Dividir el plaintext de 64 bits en 4 palabras de 16 bits
        # Paper: "Let w1,w2,w3,w4 be 16-bit words..."
        self.splitWord(plaintext)

        # PASO 2: Aplicar 32 rondas según las reglas A y B
        # Paper: "The encryption operation consists of 32 steps"
        for round in range(1, 33):  # Rondas 1 a 32 inclusive
            
            # Rondas 1-8 y 17-24: Aplicar REGLA A
            # Paper: "Steps 1 through 8 are rule A..."
            if (1 <= round <= 8) or (17 <= round <= 24):
                self.A(round, key)
                self.printStatus(round)  # Debug: imprimir estado después de cada ronda
            
            # Rondas 9-16 y 25-32: Aplicar REGLA B
            # Paper: "...steps 9 through 16 are rule B..."
            if (9 <= round <= 16) or (25 <= round <= 32):
                self.B(round, key)
                self.printStatus(round)  # Debug: imprimir estado después de cada ronda

        # PASO 3: Retornar el ciphertext como concatenación de w1||w2||w3||w4
        # Paper: "The output is w1,w2,w3,w4"
        return self.appendWords()


    def decrypt(self, ciphertext, key):
        """
        Función de DESENCRIPTACIÓN principal.
        
        Paper Sección B.2: "Decryption"
        
        Args:
            ciphertext: Entero de 64 bits a descifrar
            key: Lista de 10 bytes (80 bits total) = clave de cifrado
        
        Returns:
            Entero de 64 bits (plaintext original)
        
        PROCESO (Paper):
        El descifrado es el proceso inverso del cifrado, aplicando las reglas
        en orden inverso:
        1. Dividir ciphertext en 4 palabras: w1, w2, w3, w4
        2. Aplicar 32 rondas en ORDEN INVERSO (32 → 1):
           - Rondas 32-25: Regla B⁻¹ (B inversa)
           - Rondas 24-17: Regla A⁻¹ (A inversa)
           - Rondas 16-9: Regla B⁻¹
           - Rondas 8-1: Regla A⁻¹
        3. Concatenar w1||w2||w3||w4 para formar el plaintext
        """
        # PASO 1: Dividir el ciphertext en 4 palabras de 16 bits
        self.splitWord(ciphertext)

        # PASO 2: Aplicar 32 rondas en ORDEN INVERSO (32 → 1)
        # Paper: "Decryption is the reverse of encryption"
        for round in reversed(range(1, 33)):  # Rondas 32 a 1 (descendente)
            
            # Rondas 32-25 y 16-9: Aplicar REGLA B INVERSA
            # Paper: "Apply the inverse of rule B..."
            if (25 <= round <= 32) or (9 <= round <= 16):
                self.Binv(round, key)
            
            # Rondas 24-17 y 8-1: Aplicar REGLA A INVERSA
            # Paper: "...and the inverse of rule A"
            if (17 <= round <= 24) or (1 <= round <= 8):
                self.Ainv(round, key)

        # PASO 3: Retornar el plaintext reconstruido
        return self.appendWords()


    def A(self, round, key):
        """
        REGLA A (Rule A) - Ronda de cifrado tipo A
        
        Paper Sección B.1: "Rule A"
        
        Transformación de las 4 palabras según la Regla A:
        
        ENTRADA: (w1, w2, w3, w4)
        SALIDA: (w1', w2', w3', w4')
        
        FÓRMULA (del paper):
        w1' = G(k, w1) ⊕ w4 ⊕ counter
        w2' = G(k, w1)
        w3' = w2
        w4' = w3
        
        Donde:
        - G es la función de permutación (4 pasos Feistel con F-table)
        - k es la ronda actual (counter en el paper)
        - ⊕ es XOR
        
        EXPLICACIÓN:
        La regla A toma w1, lo procesa con la función G, y:
        1. El resultado G(k,w1) se XOR con w4 y el contador → nuevo w1
        2. El resultado G(k,w1) sin XOR con w4 → nuevo w2
        3. w2 se desplaza a w3
        4. w3 se desplaza a w4
        """
        # Guardar valores originales en variables temporales
        # (necesario porque vamos a sobrescribir w1, w2, w3, w4)
        c1 = self.w1
        c2 = self.w2
        c3 = self.w3
        
        # Aplicar la transformación según la Regla A del paper
        # Paper: "w1 := G(w1) XOR w4 XOR k"
        self.w1 = self.G(round, key, c1) ^ self.w4 ^ round
        
        # Paper: "w2 := G(w1)"
        # Nota: Usa c1 (el valor original de w1), no el nuevo w1
        self.w2 = self.G(round, key, c1)
        
        # Paper: "w3 := w2, w4 := w3"
        # Desplazamiento de palabras
        self.w3 = c2  # w3 toma el valor original de w2
        self.w4 = c3  # w4 toma el valor original de w3


    def Ainv(self, round, key):
        """
        REGLA A INVERSA (Rule A Inverse) - Para descifrado
        
        Paper Sección B.2: "Inverse of Rule A"
        
        Invierte la transformación de la Regla A para el descifrado.
        
        ENTRADA: (w1', w2', w3', w4') [salida de Regla A]
        SALIDA: (w1, w2, w3, w4) [entrada original a Regla A]
        
        FÓRMULA INVERSA (derivada del paper):
        w1 = G⁻¹(k, w2)  [porque w2' = G(k, w1)]
        w2 = w3'
        w3 = w4'
        w4 = w1' ⊕ w2' ⊕ k
        
        EXPLICACIÓN:
        Para deshacer la Regla A:
        1. w1 se recupera aplicando G inversa a w2
        2. Las palabras se desplazan hacia atrás (w2←w3, w3←w4)
        3. w4 se recupera con XOR: w1' ⊕ w2' ⊕ k = (G⊕w4⊕k) ⊕ G ⊕ k = w4
        """
        # Guardar valores originales
        c1 = self.w1
        c2 = self.w2
        
        # Recuperar w1 original: w2' = G(k, w1) → w1 = G⁻¹(k, w2')
        # Paper: "Solve for the original values"
        self.w1 = self.Ginv(round, key, c2)
        
        # Desplazar palabras hacia atrás
        self.w2 = self.w3  # w2 ← w3'
        self.w3 = self.w4  # w3 ← w4'
        
        # Recuperar w4: w1' = G⊕w4⊕k → w4 = w1'⊕G⊕k = w1'⊕w2'⊕k
        self.w4 = c1 ^ c2 ^ round


    def B(self, round, key):
        """
        REGLA B (Rule B) - Ronda de cifrado tipo B
        
        Paper Sección B.1: "Rule B"
        
        Transformación de las 4 palabras según la Regla B:
        
        ENTRADA: (w1, w2, w3, w4)
        SALIDA: (w1', w2', w3', w4')
        
        FÓRMULA (del paper):
        w1' = w4
        w2' = G(k, w1)
        w3' = w1 ⊕ w2 ⊕ counter
        w4' = w3
        
        DIFERENCIA CON REGLA A:
        - Regla A: w1 pasa por G y afecta a w1' y w2'
        - Regla B: w1 pasa por G pero solo afecta a w2', w1' toma w4
        
        EXPLICACIÓN:
        La regla B rota las palabras de manera diferente a A:
        1. w4 se mueve directamente a w1
        2. w1 procesado con G → nuevo w2
        3. w1 ⊕ w2 ⊕ contador → nuevo w3
        4. w3 se mueve a w4
        """
        # Guardar valores originales
        c1 = self.w1
        c2 = self.w2
        c3 = self.w3
        
        # Aplicar la transformación según la Regla B del paper
        # Paper: "w1 := w4"
        self.w1 = self.w4
        
        # Paper: "w2 := G(w1)"
        self.w2 = self.G(round, key, c1)
        
        # Paper: "w3 := w1 XOR w2 XOR k"
        self.w3 = c1 ^ c2 ^ round
        
        # Paper: "w4 := w3"
        self.w4 = c3


    def Binv(self, round, key):
        """
        REGLA B INVERSA (Rule B Inverse) - Para descifrado
        
        Paper Sección B.2: "Inverse of Rule B"
        
        Invierte la transformación de la Regla B para el descifrado.
        
        ENTRADA: (w1', w2', w3', w4') [salida de Regla B]
        SALIDA: (w1, w2, w3, w4) [entrada original a Regla B]
        
        FÓRMULA INVERSA (derivada del paper):
        w1 = G⁻¹(k, w2')  [porque w2' = G(k, w1)]
        w2 = G⁻¹(k, w2') ⊕ w3' ⊕ k  [recuperar desde w3' = w1⊕w2⊕k]
        w3 = w4'
        w4 = w1'
        
        EXPLICACIÓN:
        Para deshacer la Regla B:
        1. w1 se recupera aplicando G inversa a w2'
        2. w2 se recupera: w3'=w1⊕w2⊕k → w2=w1⊕w3'⊕k (pero w1=G⁻¹(w2'))
        3. Las palabras se desplazan: w3←w4', w4←w1'
        """
        # Guardar valor original de w1
        c1 = self.w1
        
        # Recuperar w1 original: w2' = G(k, w1) → w1 = G⁻¹(k, w2')
        self.w1 = self.Ginv(round, key, self.w2)
        
        # Recuperar w2: w3' = w1⊕w2⊕k → w2 = w1⊕w3'⊕k
        # Pero aquí w1 ya es el nuevo (recuperado), así que usamos G⁻¹(w2')
        self.w2 = self.Ginv(round, key, self.w2) ^ self.w3 ^ round
        
        # Desplazar palabras hacia atrás
        self.w3 = self.w4  # w3 ← w4'
        self.w4 = c1       # w4 ← w1'


    def G(self, round, key, w):
        """
        FUNCIÓN G - Función de permutación central de SKIPJACK
        
        Paper Sección B: "The G permutation"
        
        La función G es una red Feistel de 4 pasos que opera sobre una
        palabra de 16 bits, usando la F-table (S-box) y bytes de la clave.
        
        ENTRADA: 
        - w: palabra de 16 bits
        - round: número de ronda (1-32)
        - key: lista de 10 bytes (clave de 80 bits)
        
        SALIDA:
        - palabra de 16 bits resultante
        
        PROCESO (Paper):
        1. Dividir w en 2 bytes: g0 (alto) y g1 (bajo)
           w = 0xABCD → g0=0xAB, g1=0xCD
        
        2. Aplicar 4 pasos Feistel:
           g2 = F[g1 ⊕ key[j]] ⊕ g0
           g3 = F[g2 ⊕ key[j+1]] ⊕ g1
           g4 = F[g3 ⊕ key[j+2]] ⊕ g2
           g5 = F[g4 ⊕ key[j+3]] ⊕ g3
           
           Donde j = (4*(round-1)) mod 10
        
        3. Retornar (g4 << 8) | g5
           g4 en byte alto, g5 en byte bajo
        
        EXPLICACIÓN:
        G es el corazón de SKIPJACK. Toma una palabra de 16 bits, la divide
        en bytes, y aplica 4 rondas de sustitución (F-table) y XOR con bytes
        de la clave, mezclando los bytes de entrada de forma no-lineal.
        """
        # g: lista de 6 bytes (g[0] a g[5])
        # Paper: "Let g1, g2, g3, g4, g5, g6 be 8-bit values"
        g = [0] * 6
        
        # PASO 1: Dividir w (16 bits) en 2 bytes de 8 bits
        # Paper: "g1 is the more significant byte, g2 the less"
        g[0] = (w >> 8) & 0xff   # g0 = byte alto (bits 15-8)
        g[1] = w & 0xff          # g1 = byte bajo (bits 7-0)
        
        # PASO 2: Calcular índice inicial de la clave
        # Paper: "The key bytes are used in the following order..."
        # j varía de 0 a 9 (índices de los 10 bytes de la clave)
        # Para cada ronda, comenzamos en una posición diferente
        j = (4 * (round - 1)) % 10
        
        # PASO 3: Aplicar 4 pasos de la red Feistel
        # Paper: "g3 := F[g2 XOR cv1] XOR g1"... (4 pasos)
        for i in range(2, 6):  # i = 2, 3, 4, 5 → genera g[2], g[3], g[4], g[5]
            # Cada paso:
            # 1. XOR del byte previo con un byte de la clave
            # 2. Aplicar F-table (sustitución no-lineal)
            # 3. XOR con el byte de dos posiciones atrás
            # Fórmula: g[i] = F[g[i-1] ⊕ key[j]] ⊕ g[i-2]
            g[i] = self.F[g[i - 1] ^ key[j]] ^ g[i - 2]
            
            # Avanzar al siguiente byte de la clave (circular)
            j = (j + 1) % 10
        
        # PASO 4: Retornar resultado como palabra de 16 bits
        # Paper: "The output is (g5, g6)" donde g5 es alto, g6 es bajo
        # g[4] → byte alto (bits 15-8)
        # g[5] → byte bajo (bits 7-0)
        return (g[4] << 8) | g[5]


    def Ginv(self, round, key, w):
        """
        FUNCIÓN G INVERSA - Invierte la función G para descifrado
        
        Paper Sección B.2: "Inverse of G permutation"
        
        La función G inversa deshace la transformación de G, procesando
        los pasos Feistel en orden inverso.
        
        ENTRADA:
        - w: palabra de 16 bits (salida de G)
        - round: número de ronda (1-32)
        - key: lista de 10 bytes
        
        SALIDA:
        - palabra de 16 bits original (entrada a G)
        
        PROCESO INVERSO:
        1. w (salida de G) = (g4 << 8) | g5
           → Extraer g4 (alto) y g5 (bajo)
        
        2. Aplicar 4 pasos Feistel EN ORDEN INVERSO:
           g3 = F[g4 ⊕ key[j]] ⊕ g5
           g2 = F[g3 ⊕ key[j-1]] ⊕ g4
           g1 = F[g2 ⊕ key[j-2]] ⊕ g3
           g0 = F[g1 ⊕ key[j-3]] ⊕ g2
           
           Donde j = (4*(round-1) + 3) mod 10
        
        3. Retornar (g0 << 8) | g1
           g0 en byte alto, g1 en byte bajo
        
        EXPLICACIÓN:
        G inversa es el proceso inverso de G. Comienza desde el resultado
        (g4, g5) y trabaja hacia atrás usando la misma F-table pero en
        orden inverso y con índices de clave en sentido contrario.
        """
        # g: lista de 6 bytes
        g = [0] * 6
        
        # PASO 1: Dividir w (salida de G) en g4 (alto) y g5 (bajo)
        # Paper: "Start with (g5, g6) from the output"
        g[4] = (w >> 8) & 0xff  # g4 = byte alto
        g[5] = w & 0xff         # g5 = byte bajo
        
        # PASO 2: Calcular índice inicial de la clave (DESDE EL FINAL)
        # En G empezábamos en j=(4*(round-1))%10 y avanzábamos +1
        # En G⁻¹ empezamos en j=(4*(round-1)+3)%10 y retrocedemos -1
        j = (4 * (round - 1) + 3) % 10
        
        # PASO 3: Aplicar 4 pasos Feistel EN ORDEN INVERSO
        # i = 3, 2, 1, 0 → genera g[3], g[2], g[1], g[0]
        for i in reversed(range(4)):  # i = 3, 2, 1, 0
            # Fórmula inversa: g[i] = F[g[i+1] ⊕ key[j]] ⊕ g[i+2]
            # (nota: los índices son +1 y +2 en lugar de -1 y -2)
            g[i] = self.F[g[i + 1] ^ key[j]] ^ g[i + 2]
            
            # Retroceder al byte previo de la clave (circular)
            j = (j - 1) % 10
        
        # PASO 4: Retornar resultado original (g0, g1)
        # Paper: "The output is (g1, g2)" original
        return (g[0] << 8) | g[1]


    def appendWords(self):
        """
        CONCATENAR las 4 palabras de 16 bits en un bloque de 64 bits.
        
        Paper: "The 64-bit output is w1||w2||w3||w4"
        
        Combina las 4 palabras en el orden:
        w1 (bits 63-48) | w2 (bits 47-32) | w3 (bits 31-16) | w4 (bits 15-0)
        
        Returns:
            Entero de 64 bits
        
        EJEMPLO:
        w1=0x3322, w2=0x1100, w3=0xDDCC, w4=0xBBAA
        → 0x33221100DDCCBBAA
        """
        # Desplazar cada palabra a su posición en el bloque de 64 bits
        x1 = self.w1 << 3 * 16  # w1 en bits 63-48 (shift 48 bits)
        x2 = self.w2 << 2 * 16  # w2 en bits 47-32 (shift 32 bits)
        x3 = self.w3 << 1 * 16  # w3 en bits 31-16 (shift 16 bits)
        x4 = self.w4            # w4 en bits 15-0  (sin shift)
        
        # Combinar con OR para formar el bloque completo
        return x1 | x2 | x3 | x4


    def splitWord(self, w):
        """
        DIVIDIR un bloque de 64 bits en 4 palabras de 16 bits.
        
        Paper: "Let w1, w2, w3, w4 be the 16-bit words..."
        
        Divide el bloque en 4 palabras y las almacena en w1, w2, w3, w4:
        w1 = bits 63-48
        w2 = bits 47-32
        w3 = bits 31-16
        w4 = bits 15-0
        
        Args:
            w: Entero de 64 bits
        
        EJEMPLO:
        w = 0x33221100DDCCBBAA
        → w1=0x3322, w2=0x1100, w3=0xDDCC, w4=0xBBAA
        """
        # Extraer cada palabra mediante shift y máscara
        self.w1 = (w >> (16 * 3)) & 0xffff  # Bits 63-48
        self.w2 = (w >> (16 * 2)) & 0xffff  # Bits 47-32
        self.w3 = (w >> (16 * 1)) & 0xffff  # Bits 31-16
        self.w4 = w & 0xffff                # Bits 15-0


    def printStatus(self, round):
        """
        IMPRIMIR el estado actual (para debugging).
        
        Muestra el número de ronda y el valor actual de w1||w2||w3||w4.
        Útil para verificar que cada ronda produce los resultados esperados.
        
        Args:
            round: Número de ronda actual (1-32)
        """
        w = self.appendWords()
        print("round=" + str(round) + "  " + hex(w))


    def defineF(self):
        """
        DEFINIR la F-table (S-box de 8→8 bits).
        
        Paper: "Table F - The F-table is a permutation on 8-bit values"
        
        La F-table es una tabla de sustitución (S-box) de 256 valores
        predefinidos por la NSA. Es la fuente de no-linealidad en SKIPJACK.
        
        NOTA IMPORTANTE:
        En la línea 3, posición 12, el paper original tiene un ERROR.
        El valor correcto es 0xe9 (no 0xc9). Este error fue documentado
        en erratas posteriores.
        
        La F-table se usa en la función G para sustituir bytes:
        F[x] = F-table[x]
        
        Ejemplo del paper: F[0x7a] = 0xd6
        """
        self.F = [
            # Fila 0 (índices 0x00-0x0F)
            0xa3, 0xd7, 0x09, 0x83, 0xf8, 0x48, 0xf6, 0xf4,
            0xb3, 0x21, 0x15, 0x78, 0x99, 0xb1, 0xaf, 0xf9,
            
            # Fila 1 (índices 0x10-0x1F)
            0xe7, 0x2d, 0x4d, 0x8a, 0xce, 0x4c, 0xca, 0x2e,
            0x52, 0x95, 0xd9, 0x1e, 0x4e, 0x38, 0x44, 0x28,
            
            # Fila 2 (índices 0x20-0x2F)
            0x0a, 0xdf, 0x02, 0xa0, 0x17, 0xf1, 0x60, 0x68,
            0x12, 0xb7, 0x7a, 0xc3, 0xe9, 0xfa, 0x3d, 0x53,
            
            # Fila 3 (índices 0x30-0x3F)
            0x96, 0x84, 0x6b, 0xba, 0xf2, 0x63, 0x9a, 0x19,
            0x7c, 0xae, 0xe5, 0xf5, 0xf7, 0x16, 0x6a, 0xa2,
            
            # Fila 4 (índices 0x40-0x4F)
            0x39, 0xb6, 0x7b, 0x0f, 0xc1, 0x93, 0x81, 0x1b,
            0xee, 0xb4, 0x1a, 0xea, 0xd0, 0x91, 0x2f, 0xb8,
            
            # Fila 5 (índices 0x50-0x5F)
            0x55, 0xb9, 0xda, 0x85, 0x3f, 0x41, 0xbf, 0xe0,
            0x5a, 0x58, 0x80, 0x5f, 0x66, 0x0b, 0xd8, 0x90,
            
            # Fila 6 (índices 0x60-0x6F)
            0x35, 0xd5, 0xc0, 0xa7, 0x33, 0x06, 0x65, 0x69,
            0x45, 0x00, 0x94, 0x56, 0x6d, 0x98, 0x9b, 0x76,
            
            # Fila 7 (índices 0x70-0x7F)
            0x97, 0xfc, 0xb2, 0xc2, 0xb0, 0xfe, 0xdb, 0x20,
            0xe1, 0xeb, 0xd6, 0xe4, 0xdd, 0x47, 0x4a, 0x1d,
            
            # Fila 8 (índices 0x80-0x8F)
            0x42, 0xed, 0x9e, 0x6e, 0x49, 0x3c, 0xcd, 0x43,
            0x27, 0xd2, 0x07, 0xd4, 0xde, 0xc7, 0x67, 0x18,
            
            # Fila 9 (índices 0x90-0x9F)
            0x89, 0xcb, 0x30, 0x1f, 0x8d, 0xc6, 0x8f, 0xaa,
            0xc8, 0x74, 0xdc, 0xc9, 0x5d, 0x5c, 0x31, 0xa4,
            
            # Fila A (índices 0xA0-0xAF)
            0x70, 0x88, 0x61, 0x2c, 0x9f, 0x0d, 0x2b, 0x87,
            0x50, 0x82, 0x54, 0x64, 0x26, 0x7d, 0x03, 0x40,
            
            # Fila B (índices 0xB0-0xBF)
            0x34, 0x4b, 0x1c, 0x73, 0xd1, 0xc4, 0xfd, 0x3b,
            0xcc, 0xfb, 0x7f, 0xab, 0xe6, 0x3e, 0x5b, 0xa5,
            
            # Fila C (índices 0xC0-0xCF)
            0xad, 0x04, 0x23, 0x9c, 0x14, 0x51, 0x22, 0xf0,
            0x29, 0x79, 0x71, 0x7e, 0xff, 0x8c, 0x0e, 0xe2,
            
            # Fila D (índices 0xD0-0xDF)
            0x0c, 0xef, 0xbc, 0x72, 0x75, 0x6f, 0x37, 0xa1,
            0xec, 0xd3, 0x8e, 0x62, 0x8b, 0x86, 0x10, 0xe8,
            
            # Fila E (índices 0xE0-0xEF)
            0x08, 0x77, 0x11, 0xbe, 0x92, 0x4f, 0x24, 0xc5,
            0x32, 0x36, 0x9d, 0xcf, 0xf3, 0xa6, 0xbb, 0xac,
            
            # Fila F (índices 0xF0-0xFF)
            0x5e, 0x6c, 0xa9, 0x13, 0x57, 0x25, 0xb5, 0xe3,
            0xbd, 0xa8, 0x3a, 0x01, 0x05, 0x59, 0x2a, 0x46
        ]


# EJEMPLO DE USO (del paper oficial)

# Paper: Ejemplo de encriptación/desencriptación
# Plaintext: 0x33221100DDCCBBAA (64 bits)
# Key: [0x00, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11] (80 bits)

PT = 0x33221100ddccbbaa  # Plaintext de 64 bits
KEY = [0x00, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]  # Clave de 80 bits (10 bytes)

print("="*70)
print("SKIPJACK - Implementación según paper oficial de la NSA")
print("="*70)

# Crear instancia de SKIPJACK
sj = SkipJack()

# ENCRIPTAR
print("\nENCRIPTACIÓN:")
print(f"Plaintext:  {hex(PT)}")
print(f"Key:        {[hex(b) for b in KEY]}")
print("\n--- Proceso de 32 rondas ---")
CT = sj.encrypt(PT, KEY)
print("\nResultado:")
print(f"Ciphertext: {hex(CT)}")

# DESENCRIPTAR
print("\nDESENCRIPTACIÓN:")
print(f"Ciphertext: {hex(CT)}")
DT = sj.decrypt(CT, KEY)
print(f"\nResultado:")
print(f"Decrypted:  {hex(DT)}")

# VERIFICAR
print("\nVERIFICACIÓN:")
if DT == PT:
    print("CORRECTO: Decrypted text coincide con el Plaintext original")
else:
    print("ERROR: Decrypted text NO coincide con el Plaintext")

print(f"\nPlaintext original: {hex(PT)}")
print(f"Decrypted text:     {hex(DT)}")
print(f"Match: {DT == PT}")


# FUNCIONES PARA USO COMO LIBRERIA

def encrypt_text(text, key_hex):
    """
    Cifra un texto usando SKIPJACK.
    
    Args:
        text: Texto a cifrar (string)
        key_hex: Clave en formato hexadecimal (20 caracteres = 80 bits)
    
    Returns:
        Texto cifrado en hexadecimal
    """
    import binascii
    
    key_bytes = list(binascii.unhexlify(key_hex))
    if len(key_bytes) != 10:
        raise ValueError("La clave debe ser de 80 bits (20 caracteres hex)")
    
    text_bytes = text.encode('utf-8')
    padding_len = 8 - (len(text_bytes) % 8)
    if padding_len == 8:
        padding_len = 0
    padded = text_bytes + bytes([padding_len] * padding_len)
    
    sj = SkipJack()
    
    result = b''
    for i in range(0, len(padded), 8):
        block = int.from_bytes(padded[i:i+8], 'big')
        encrypted = sj.encrypt(block, key_bytes)
        result += encrypted.to_bytes(8, 'big')
    
    return binascii.hexlify(result).decode('ascii')


def decrypt_text(encrypted_hex, key_hex):
    """
    Descifra un texto cifrado con SKIPJACK.
    
    Args:
        encrypted_hex: Texto cifrado en hexadecimal
        key_hex: Clave en formato hexadecimal (20 caracteres = 80 bits)
    
    Returns:
        Texto descifrado (string)
    """
    import binascii
    
    key_bytes = list(binascii.unhexlify(key_hex))
    if len(key_bytes) != 10:
        raise ValueError("La clave debe ser de 80 bits (20 caracteres hex)")
    
    sj = SkipJack()
    
    encrypted = binascii.unhexlify(encrypted_hex)
    result = b''
    for i in range(0, len(encrypted), 8):
        block = int.from_bytes(encrypted[i:i+8], 'big')
        decrypted = sj.decrypt(block, key_bytes)
        result += decrypted.to_bytes(8, 'big')
    
    if result:
        padding_len = result[-1]
        if 0 < padding_len <= 8:
            result = result[:-padding_len]
    
    return result.decode('utf-8')
