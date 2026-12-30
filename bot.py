# -*- coding: utf-8 -*-
"""
HTML -> APK Bot (Telegram)
==========================

Recebe um .zip contendo um site estatico (HTML/CSS/JS/imagens/fontes),
valida que o conteudo e seguro (apenas arquivos web, sem binarios/
executaveis embutidos), injeta o conteudo num projeto Android/Kotlin
de template (WebView) e builda + assina um APK usando o Gradle Wrapper
e um keystore que VOCE controla.

Isso gera um "wrapper" tipo PWA-to-APK: o app so exibe seu site local
dentro de uma WebView. Nao executa codigo nativo arbitrario do ZIP.

REQUISITOS NO SERVIDOR ONDE O BOT RODA:
    - Python 3.10+
    - pip install python-telegram-bot==21.*
    - Android SDK + Gradle (ou use o gradlew incluido no template,
      que baixa o Gradle automaticamente na primeira execucao)
    - JDK 17
    - Um keystore proprio para assinar o APK (veja README.md:
      "gerar keystore")

VARIAVEIS DE AMBIENTE NECESSARIAS:
    HTML2APK_BOT_TOKEN      - token do bot Telegram (dado pelo @BotFather)
    OWNER_ID                - seu ID numérico do Telegram (dono do bot).
                              NÃO bloqueia o uso geral do bot — qualquer
                              pessoa pode usá-lo por padrão. Serve apenas
                              para liberar o painel "⚙️ Configurações
                              restritas" no menu, visível só para o dono,
                              de onde dá pra ligar/desligar o acesso
                              público em tempo real. Deixe vazio se não
                              quiser esse painel.
    ANDROID_HOME            - caminho do Android SDK
    KEYSTORE_PATH           - caminho do seu arquivo .jks/.keystore
                              (ignorado se KEYSTORE_BASE64 estiver definido)
    KEYSTORE_BASE64         - alternativa a KEYSTORE_PATH: conteúdo do
                              keystore codificado em base64 (útil para
                              colar em um único campo de variável de
                              ambiente, ex.: Render Secret Files)
    KEYSTORE_PASSWORD       - senha do keystore
    KEY_ALIAS               - alias da chave dentro do keystore
    KEY_PASSWORD            - senha da chave (pode ser igual ao keystore)

COMO RODAR:
    export HTML2APK_BOT_TOKEN="seu_token"
    export OWNER_ID="123456789"
    export ANDROID_HOME="/caminho/para/android-sdk"
    export KEYSTORE_PATH="/caminho/para/minha.keystore"
    export KEYSTORE_PASSWORD="minha_senha"
    export KEY_ALIAS="meualias"
    export KEY_PASSWORD="minha_senha"
    python bot.py
"""

import os
import re
import base64
import shutil
import logging
import zipfile
import tempfile
import subprocess
from pathlib import Path

from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    Application,
    CommandHandler,
    CallbackQueryHandler,
    MessageHandler,
    ContextTypes,
    filters,
)

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger("html2apk_bot")

# ---------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------
TOKEN = os.environ.get(
    "HTML2APK_BOT_TOKEN",
    "9284984403:AAFBZrAOeiSJDc7FKur4KeSlJn7JsJw4RZg",
)
if not TOKEN:
    raise RuntimeError("Defina a variavel de ambiente HTML2APK_BOT_TOKEN.")

_owner_id_raw = os.environ.get("OWNER_ID", "7564316203").strip()
OWNER_ID = int(_owner_id_raw) if _owner_id_raw.isdigit() else None

# Se KEYSTORE_BASE64 estiver definido, decodifica para um arquivo local
# e usa esse caminho (sobrescreve KEYSTORE_PATH em tempo de execucao).
_keystore_b64 = os.environ.get("KEYSTORE_BASE64", "").strip()
if _keystore_b64:
    _keystore_dir = Path(tempfile.gettempdir()) / "html2apk_keystore"
    _keystore_dir.mkdir(exist_ok=True)
    _keystore_file = _keystore_dir / "release.keystore"
    _keystore_file.write_bytes(base64.b64decode(_keystore_b64))
    os.environ["KEYSTORE_PATH"] = str(_keystore_file)
    logger.info("Keystore decodificado de KEYSTORE_BASE64 para %s", _keystore_file)

TEMPLATE_DIR = Path(__file__).parent / "android_template"
MAX_ZIP_SIZE_MB = 50
MAX_FILES = 2000

# Extensoes permitidas dentro do ZIP (conteudo puramente web/estatico)
ALLOWED_EXTENSIONS = {
    ".html", ".htm", ".css", ".js", ".mjs", ".json",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".wav",
    ".txt", ".map",
}

# Extensoes/assinaturas que nunca sao aceitas (binarios/executaveis)
BLOCKED_EXTENSIONS = {
    ".exe", ".dll", ".so", ".dex", ".apk", ".jar", ".sh", ".bat",
    ".cmd", ".ps1", ".msi", ".bin", ".com", ".scr", ".vbs",
    ".jsp", ".php", ".py", ".rb", ".pl", ".cgi",
}

# Assinaturas de magic bytes de executaveis conhecidos (defesa extra,
# caso alguem renomeie a extensao para burlar o filtro acima)
MAGIC_BYTES_BLOCKLIST = [
    b"MZ",              # PE (Windows .exe/.dll)
    b"\x7fELF",         # ELF (Linux binario/.so)
    b"dex\n",           # Android DEX
    b"PK\x03\x04",      # ZIP/APK/JAR aninhado -- tratamos a parte
]


class ZipInvalido(Exception):
    pass


def eh_dono(update: Update) -> bool:
    """OWNER_ID identifica o dono — usado só para liberar o painel
    de configurações restritas, não para bloquear o uso geral do bot."""
    if OWNER_ID is None:
        return False
    usuario = update.effective_user
    return usuario is not None and usuario.id == OWNER_ID


def acesso_publico_liberado(context: ContextTypes.DEFAULT_TYPE) -> bool:
    """Controla se qualquer pessoa pode usar o bot (padrão: sim).
    O dono pode ligar/desligar isso pelo painel de configurações."""
    return context.bot_data.get("acesso_publico", True)


async def usuario_pode_usar(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    """Retorna True e avisa o usuário se o acesso estiver negado.
    O dono sempre pode usar; os demais dependem de acesso_publico."""
    if eh_dono(update) or acesso_publico_liberado(context):
        return True
    if update.effective_message:
        await update.effective_message.reply_text(
            "🔒 O acesso público a este bot está desativado no momento."
        )
    elif update.callback_query:
        await update.callback_query.answer(
            "Acesso desativado pelo dono do bot.", show_alert=True
        )
    return False


async def bloquear_se_nao_dono(update: Update) -> bool:
    """Usado só nas ações do painel restrito (ex.: ligar/desligar acesso)."""
    if eh_dono(update):
        return False
    if update.effective_message:
        await update.effective_message.reply_text(
            "🔒 Essa configuração é restrita ao dono do bot."
        )
    elif update.callback_query:
        await update.callback_query.answer(
            "Restrito ao dono do bot.", show_alert=True
        )
    return True


def validar_e_extrair_zip(caminho_zip: str, destino: Path) -> None:
    """Valida o conteudo do ZIP e extrai apenas se for seguro."""
    tamanho_mb = os.path.getsize(caminho_zip) / (1024 * 1024)
    if tamanho_mb > MAX_ZIP_SIZE_MB:
        raise ZipInvalido(f"ZIP muito grande ({tamanho_mb:.1f} MB). Limite: {MAX_ZIP_SIZE_MB} MB.")

    with zipfile.ZipFile(caminho_zip) as zf:
        nomes = zf.namelist()
        if len(nomes) > MAX_FILES:
            raise ZipInvalido("ZIP contem arquivos demais.")

        tem_index = False

        for nome in nomes:
            # Bloqueia path traversal (../../etc)
            normalizado = os.path.normpath(nome)
            if normalizado.startswith("..") or os.path.isabs(normalizado):
                raise ZipInvalido(f"Caminho suspeito no ZIP: {nome}")

            if nome.endswith("/"):
                continue  # diretorio

            ext = Path(nome).suffix.lower()

            if ext in BLOCKED_EXTENSIONS:
                raise ZipInvalido(
                    f"Arquivo não permitido encontrado: {nome}\n"
                    "O bot só aceita conteúdo web estático (html/css/js/imagens/fontes)."
                )

            if ext not in ALLOWED_EXTENSIONS:
                raise ZipInvalido(
                    f"Extensão não reconhecida: {nome}\n"
                    "Apenas arquivos de site estático são permitidos."
                )

            if re.search(r"index\.html?$", nome, re.IGNORECASE) and "/" not in nome.strip("/"):
                tem_index = True

            # Checagem de magic bytes para pegar binarios camuflados
            with zf.open(nome) as f:
                cabecalho = f.read(8)
                for assinatura in MAGIC_BYTES_BLOCKLIST:
                    if cabecalho.startswith(assinatura):
                        raise ZipInvalido(
                            f"Conteúdo binário suspeito detectado em: {nome}\n"
                            "Esse tipo de arquivo não é permitido."
                        )

        if not tem_index:
            raise ZipInvalido(
                "Nenhum 'index.html' encontrado na raiz do ZIP. "
                "O site precisa ter um index.html na raiz."
            )

        zf.extractall(destino)


def preparar_projeto_android(www_extraido: Path, nome_app: str) -> Path:
    """Copia o template Android e injeta o conteudo web em assets/www."""
    projeto_tmp = Path(tempfile.mkdtemp(prefix="html2apk_"))
    shutil.copytree(TEMPLATE_DIR, projeto_tmp, dirs_exist_ok=True)

    www_destino = projeto_tmp / "app" / "src" / "main" / "assets" / "www"
    if www_destino.exists():
        shutil.rmtree(www_destino)
    shutil.copytree(www_extraido, www_destino)

    # Ajusta o nome do app exibido (strings.xml)
    strings_path = projeto_tmp / "app" / "src" / "main" / "res" / "values" / "strings.xml"
    nome_seguro = re.sub(r"[^A-Za-z0-9 _-]", "", nome_app)[:30] or "Meu App"
    strings_path.write_text(
        f'<?xml version="1.0" encoding="utf-8"?>\n'
        f"<resources>\n"
        f'    <string name="app_name">{nome_seguro}</string>\n'
        f"</resources>\n",
        encoding="utf-8",
    )

    return projeto_tmp


def buildar_e_assinar(projeto_dir: Path) -> Path:
    """Roda o Gradle Wrapper para gerar e assinar o APK de release."""
    gradlew = projeto_dir / "gradlew"
    gradlew.chmod(0o755)

    env = os.environ.copy()
    for var in ("KEYSTORE_PATH", "KEYSTORE_PASSWORD", "KEY_ALIAS", "KEY_PASSWORD"):
        if not env.get(var):
            raise RuntimeError(f"Variável de ambiente {var} não definida no servidor.")

    resultado = subprocess.run(
        [str(gradlew), "assembleRelease", "--no-daemon"],
        cwd=projeto_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=900,
    )

    if resultado.returncode != 0:
        logger.error("Falha no build:\n%s", resultado.stdout[-4000:])
        raise RuntimeError(
            "Falha ao compilar o APK. Verifique os logs do servidor.\n"
            f"Saída: ...{resultado.stdout[-500:]}"
        )

    apk_path = (
        projeto_dir / "app" / "build" / "outputs" / "apk" / "release" / "app-release.apk"
    )
    if not apk_path.exists():
        raise RuntimeError("Build concluído mas o APK assinado não foi encontrado.")

    return apk_path


# ---------------------------------------------------------------------
# Menu de botões
# ---------------------------------------------------------------------
def menu_principal(update: Update) -> InlineKeyboardMarkup:
    botoes = [
        [InlineKeyboardButton("📦 Enviar site (.zip) → gerar APK", callback_data="menu_enviar_zip")],
        [InlineKeyboardButton("✏️ Definir nome do app", callback_data="menu_definir_nome")],
        [InlineKeyboardButton("📊 Status / limites", callback_data="menu_status")],
        [InlineKeyboardButton("ℹ️ Ajuda", callback_data="menu_ajuda")],
    ]
    if eh_dono(update):
        botoes.append(
            [InlineKeyboardButton("⚙️ Configurações restritas (dono)", callback_data="menu_admin")]
        )
    return InlineKeyboardMarkup(botoes)


def menu_admin(context: ContextTypes.DEFAULT_TYPE) -> InlineKeyboardMarkup:
    ligado = acesso_publico_liberado(context)
    label_toggle = (
        "🔴 Desativar acesso público" if ligado else "🟢 Ativar acesso público"
    )
    botoes = [
        [InlineKeyboardButton(label_toggle, callback_data="admin_toggle_acesso")],
        [InlineKeyboardButton("⬅️ Voltar", callback_data="admin_voltar")],
    ]
    return InlineKeyboardMarkup(botoes)


TEXTO_AJUDA = (
    "👋 *HTML → APK Bot*\n\n"
    "Eu transformo um site estático (HTML/CSS/JS) num app Android "
    "(APK assinado) que exibe esse site dentro de uma WebView.\n\n"
    "*Como usar:*\n"
    "1️⃣ Toque em *Definir nome do app* (opcional, padrão é 'Meu App')\n"
    "2️⃣ Toque em *Enviar site* e mande o arquivo `.zip` (precisa ter "
    "um `index.html` na raiz)\n"
    "3️⃣ Aguarde a validação e o build — eu devolvo o `.apk` assinado\n\n"
    "⚠️ *Segurança:* só aceito arquivos de site estático (html/css/js/"
    "imagens/fontes). Qualquer executável ou binário dentro do ZIP faz "
    "o envio ser rejeitado automaticamente, sem compilar nada."
)


# ---------------------------------------------------------------------
# Handlers do Telegram
# ---------------------------------------------------------------------
async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await usuario_pode_usar(update, context):
        return
    await update.message.reply_text(
        TEXTO_AJUDA,
        reply_markup=menu_principal(update),
        parse_mode="Markdown",
    )


async def menu_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query

    # Ações do painel restrito: checam se é o dono, não o acesso público
    if query.data in ("menu_admin", "admin_toggle_acesso", "admin_voltar"):
        if await bloquear_se_nao_dono(update):
            return
        await query.answer()

        if query.data == "menu_admin":
            await query.message.reply_text(
                "⚙️ *Configurações restritas*",
                reply_markup=menu_admin(context),
                parse_mode="Markdown",
            )
        elif query.data == "admin_toggle_acesso":
            atual = acesso_publico_liberado(context)
            context.bot_data["acesso_publico"] = not atual
            novo_estado = "ativado 🟢" if not atual else "desativado 🔴"
            await query.message.edit_text(
                f"⚙️ *Configurações restritas*\n\nAcesso público agora está: {novo_estado}",
                reply_markup=menu_admin(context),
                parse_mode="Markdown",
            )
        elif query.data == "admin_voltar":
            await query.message.edit_text(
                TEXTO_AJUDA, reply_markup=menu_principal(update), parse_mode="Markdown"
            )
        return

    # Demais ações: dependem do acesso público (ou o dono, que sempre pode)
    if not await usuario_pode_usar(update, context):
        return
    await query.answer()

    if query.data == "menu_enviar_zip":
        context.chat_data["aguardando_zip"] = True
        await query.message.reply_text(
            "📤 Envie agora o arquivo *.zip* do seu site (precisa ter "
            "`index.html` na raiz).",
            parse_mode="Markdown",
        )

    elif query.data == "menu_definir_nome":
        context.chat_data["aguardando_nome"] = True
        await query.message.reply_text(
            "✏️ Digite o nome que o app deve ter (ex.: `Meu Site App`)."
        )

    elif query.data == "menu_status":
        nome_atual = context.chat_data.get("nome_app", "Meu App")
        restricao = "aberto a qualquer usuário" if acesso_publico_liberado(context) else "restrito ao dono"
        await query.message.reply_text(
            "📊 *Status do bot*\n\n"
            f"• Nome de app atual: `{nome_atual}`\n"
            f"• Limite de tamanho de ZIP: {MAX_ZIP_SIZE_MB} MB\n"
            f"• Limite de arquivos por ZIP: {MAX_FILES}\n"
            f"• Acesso: {restricao}",
            parse_mode="Markdown",
        )

    elif query.data == "menu_ajuda":
        await query.message.reply_text(TEXTO_AJUDA, parse_mode="Markdown")


async def mensagem_texto(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Captura o texto digitado depois de 'Definir nome do app'."""
    if not await usuario_pode_usar(update, context):
        return
    if context.chat_data.get("aguardando_nome"):
        nome = update.message.text.strip()
        context.chat_data["nome_app"] = nome or "Meu App"
        context.chat_data["aguardando_nome"] = False
        await update.message.reply_text(
            f"✅ Nome do app definido como: *{context.chat_data['nome_app']}*",
            parse_mode="Markdown",
            reply_markup=menu_principal(update),
        )
        return

    await update.message.reply_text(
        "Use o menu de botões abaixo ou envie /start.",
        reply_markup=menu_principal(update),
    )


async def definir_nome(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Mantido para quem preferir o comando direto /nome."""
    if not await usuario_pode_usar(update, context):
        return
    nome = " ".join(context.args).strip() if context.args else ""
    context.chat_data["nome_app"] = nome or "Meu App"
    await update.message.reply_text(f"Nome do app definido como: {context.chat_data['nome_app']}")


async def receber_zip(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await usuario_pode_usar(update, context):
        return
    documento = update.message.document
    if not documento.file_name.lower().endswith(".zip"):
        await update.message.reply_text("Por favor, envie um arquivo .zip.")
        return
    context.chat_data["aguardando_zip"] = False

    status = await update.message.reply_text("📦 Baixando e validando o ZIP...")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        zip_local = tmp_path / "site.zip"

        arquivo = await documento.get_file()
        await arquivo.download_to_drive(str(zip_local))

        www_extraido = tmp_path / "www"
        www_extraido.mkdir()

        try:
            validar_e_extrair_zip(str(zip_local), www_extraido)
        except ZipInvalido as e:
            await status.edit_text(f"🚫 ZIP rejeitado:\n\n{e}")
            return

        await status.edit_text("✅ ZIP válido. Preparando projeto Android...")

        nome_app = context.chat_data.get("nome_app", "Meu App")
        projeto_dir = preparar_projeto_android(www_extraido, nome_app)

        await status.edit_text("🛠️ Compilando e assinando o APK (pode levar alguns minutos)...")

        try:
            apk_path = buildar_e_assinar(projeto_dir)
        except RuntimeError as e:
            await status.edit_text(f"❌ Erro no build:\n\n{e}")
            shutil.rmtree(projeto_dir, ignore_errors=True)
            return

        await status.edit_text("📤 Build concluído! Enviando o APK...")
        with open(apk_path, "rb") as f:
            await update.message.reply_document(
                document=f,
                filename=f"{re.sub(r'[^A-Za-z0-9_-]', '_', nome_app)}.apk",
                caption="✅ APK assinado gerado com sucesso.",
            )

        shutil.rmtree(projeto_dir, ignore_errors=True)


async def erro_generico(update: Update, context: ContextTypes.DEFAULT_TYPE):
    logger.error("Erro não tratado", exc_info=context.error)
    if update and update.message:
        await update.message.reply_text(
            "Ocorreu um erro inesperado. Tente novamente ou contate o administrador."
        )


def main():
    app = Application.builder().token(TOKEN).build()

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("nome", definir_nome))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, mensagem_texto))
    app.add_handler(MessageHandler(filters.Document.ALL, receber_zip))
    app.add_handler(CallbackQueryHandler(menu_callback))
    app.add_error_handler(erro_generico)

    logger.info("HTML->APK Bot iniciado.")
    app.run_polling()


if __name__ == "__main__":
    main()