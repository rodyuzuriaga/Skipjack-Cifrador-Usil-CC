import streamlit as st
import os
from pymongo import MongoClient
from dotenv import load_dotenv
import re
import binascii
import random
import hashlib
import secrets
from datetime import datetime

# Importar las funciones de SKIPJACK desde la librería correcta
from skipjack_block_cipher import encrypt_text, decrypt_text

load_dotenv()
MONGODB_URI = (os.getenv('MONGODB_URI') or st.secrets.get("MONGODB_URI", "")) + "?retryWrites=true&w=majority"
DB_NAME = os.getenv('MONGODB_DB', 'cifrador_db')

@st.cache_resource
def get_db():
    client = MongoClient(MONGODB_URI)
    return client[DB_NAME]

def generate_cipher_id():
    """Genera un ID único en formato SKIP-XXXX (4 caracteres hex)"""
    return f"SKIP-{secrets.token_hex(2).upper()}"  # Formato: SKIP-A7F3

def save_to_db(mode, input_text, key_used, output, original_text=None):
    db = get_db()
    coll = db['cifrados']
    
    # Generar ID único para este cifrado en formato SKIP-XXXX
    cipher_id = generate_cipher_id()
    while coll.find_one({'cipher_id': cipher_id}):  # Asegurar unicidad
        cipher_id = generate_cipher_id()
    
    # Crear hash seguro de la clave para búsqueda (no reversible)
    key_hash = hashlib.sha256(key_used.encode()).hexdigest()
    
    doc = {
        'cipher_id': cipher_id,  # ID único tipo SKIP-XXXX
        'mode': mode,
        'ciphertext': output,  # Texto cifrado completo (hex)
        'key_hash': key_hash,  # Hash completo de la clave para verificación
        'timestamp': datetime.now().timestamp()  # Timestamp actual para ordenar
    }
    
    # SEGURIDAD: Guardar el texto cifrado como backup
    # El mismo ciphertext sirve como backup para recuperar el original
    if original_text:
        encrypted_backup = output  # Usamos el mismo texto cifrado
        doc['encrypted_backup'] = encrypted_backup
    
    coll.insert_one(doc)
    return cipher_id  # Retornar el ID generado

def main():
    # Sidebar con selección de modo
    with st.sidebar:
        st.header("Modo")
        mode = st.radio("Selecciona operación:", ["Cifrar", "Descifrar"])
        
        st.markdown("---")
        with st.expander("Sobre SKIPJACK"):
            st.markdown("""
            **SKIPJACK** es un algoritmo de cifrado de bloques desarrollado por la NSA en 1993.
            
            - **Bloques**: 64 bits
            - **Clave**: 80 bits (20 caracteres hex)
            - **Rondas**: 32
            - **Modo**: ECB (bloques independientes)
            
            Usado históricamente en tarjetas inteligentes Fortezza.
            """)

    # CSS personalizado para centrar y mejorar diseño
    st.markdown("""
    <style>
    .main .block-container {
        max-width: 1200px;
        padding-top: 2rem;
        padding-bottom: 2rem;
    }
    .stTextArea textarea, .stTextInput input {
        border-radius: 10px;
        border: 1px solid #ddd;
    }
    .stButton button {
        border-radius: 10px;
        background-color: #FF4500;
        color: white;
        border: none;
        padding: 8px 16px;
        font-size: 14px;
        height: 38px;
    }
    .stButton button:hover {
        background-color: #FF6347;
    }
    .generate-btn {
        margin-top: 25px;
    }
    </style>
    """, unsafe_allow_html=True)

    st.title('🔐 Cifrador SKIPJACK')

    # Limpiar clave al cambiar modo
    if 'last_mode' not in st.session_state:
        st.session_state['last_mode'] = mode
    if st.session_state['last_mode'] != mode:
        st.session_state['key'] = ''
        st.session_state['last_mode'] = mode

    # Layout de dashboard: izquierda para operación, derecha para historial
    col_left, col_right = st.columns([2, 1])

    with col_left:
        if mode == "Cifrar":
            st.subheader("🔒 Cifrar Texto")
            with st.container():
                text = st.text_area("Ingresa el texto a cifrar:", height=120, placeholder="Escribe aquí tu mensaje...", label_visibility="visible")
                
                key = st.text_input("Clave (20 caracteres hex):", value=st.session_state.get('key', ''), max_chars=20, placeholder="Ej: 00998877665544332211", label_visibility="visible")
                
                if st.button("Generar Clave", key="gen_key_encrypt", use_container_width=True):
                    st.session_state['key'] = ''.join(random.choice('0123456789abcdef') for _ in range(20))
                    st.rerun()
                
                if key:
                    st.code(key, language=None)
                
                st.markdown("---")
                if st.button("🚀 Cifrar Ahora", use_container_width=True):
                    if not text.strip():
                        st.error("⚠️ Ingresa texto a cifrar.")
                    elif len(key) != 20:
                        st.error("⚠️ La clave debe tener exactamente 20 caracteres hex.")
                    else:
                        try:
                            encrypted = encrypt_text(text, key)
                            cipher_id = save_to_db("encrypt", text, key, encrypted, original_text=text)
                            
                            st.success("✅ Texto cifrado exitosamente!")
                            
                            # Mostrar ID del cifrado (grande y destacado)
                            st.markdown("### 🔑 ID del Cifrado:")
                            st.code(cipher_id, language=None)
                            st.info("Guarda este ID para descifrar más tarde")
                            
                            # Mostrar también el ciphertext completo (colapsable)
                            with st.expander("Ver texto cifrado completo (hex)"):
                                st.code(encrypted, language=None)
                            
                            # Limpiar campos sin rerun
                            st.session_state['key'] = ''
                        except Exception as e:
                            st.error(f"Error: {e}")
        else:
            st.subheader("🔓 Descifrar Texto")
            with st.container():
                cipher_id = st.text_input("Ingresa el ID del cifrado:", placeholder="Ej: SKIP-A7F3", max_chars=9, label_visibility="visible")
                
                key = st.text_input("Clave (20 caracteres hex):", value=st.session_state.get('key', ''), max_chars=20, placeholder="La misma clave usada para cifrar", label_visibility="visible", key="decrypt_key")
                
                st.markdown("---")
                if st.button("🚀 Descifrar Ahora", use_container_width=True):
                    if not cipher_id.strip():
                        st.error("⚠️ Ingresa el ID del cifrado.")
                    elif len(key) != 20:
                        st.error("⚠️ La clave debe tener exactamente 20 caracteres hex.")
                    else:
                        try:
                            # Buscar en BD por ID
                            db = get_db()
                            coll = db['cifrados']
                            key_hash = hashlib.sha256(key.encode()).hexdigest()
                            
                            # Buscar por ID (case-insensitive para formato SKIP-XXXX)
                            record = coll.find_one({'cipher_id': cipher_id.upper(), 'key_hash': key_hash})
                            
                            if record and 'encrypted_backup' in record:
                                # Recuperar el texto original descifrando directamente con SKIPJACK
                                decrypted = decrypt_text(record['encrypted_backup'], key)
                                
                                st.success("✅ Texto descifrado exitosamente!")
                                st.subheader("📝 Texto Original")
                                st.code(decrypted, language=None)
                                
                                # Mostrar ciphertext completo (colapsable)
                                with st.expander("Ver texto cifrado original (hex)"):
                                    st.code(record['ciphertext'], language=None)
                            else:
                                st.error("❌ ID no encontrado o clave incorrecta.")
                                st.info("Verifica que el ID y la clave sean correctos.")
                        except Exception as e:
                            st.error(f"❌ Error al descifrar: {e}")

    with col_right:
        st.subheader("Últimos Cifrados")
        db = get_db()
        records = list(db['cifrados'].find().sort('timestamp', -1).limit(15))
        if records:
            st.markdown("**IDs de cifrado:**")
            for idx, r in enumerate(records, 1):
                cipher_id = r.get('cipher_id', 'N/A')
                # Mostrar con estilo uniforme
                st.code(cipher_id, language=None)
        else:
            st.info("No hay cifrados registrados aún.")

if __name__ == '__main__':
    main()