# ---------------------------------------------------------------------
# Dockerfile - HTML -> APK Bot
# Imagem com JDK 17 + Android SDK (cmdline-tools) + Python, prontos
# para buildar e assinar APKs via Gradle.
# ---------------------------------------------------------------------
FROM eclipse-temurin:17-jdk-jammy

ENV DEBIAN_FRONTEND=noninteractive \
    ANDROID_HOME=/opt/android-sdk \
    ANDROID_SDK_ROOT=/opt/android-sdk \
    PATH="${PATH}:/opt/android-sdk/cmdline-tools/latest/bin:/opt/android-sdk/platform-tools"

# ------------------------------------------------------------------
# Dependencias de sistema
# ------------------------------------------------------------------
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 \
        python3-pip \
        unzip \
        wget \
        git \
    && rm -rf /var/lib/apt/lists/*

# ------------------------------------------------------------------
# Android SDK command-line tools
# ------------------------------------------------------------------
RUN mkdir -p ${ANDROID_HOME}/cmdline-tools \
    && cd ${ANDROID_HOME}/cmdline-tools \
    && wget -q https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip -O cmdline-tools.zip \
    && unzip -q cmdline-tools.zip \
    && rm cmdline-tools.zip \
    && mv cmdline-tools latest

# Aceita as licencas e instala as plataformas/build-tools necessarias
RUN yes | sdkmanager --licenses >/dev/null \
    && sdkmanager --install \
        "platform-tools" \
        "platforms;android-34" \
        "build-tools;34.0.0" >/dev/null

# ------------------------------------------------------------------
# Dependencias Python do bot
# ------------------------------------------------------------------
WORKDIR /app
COPY requirements.txt .
RUN pip3 install --no-cache-dir -r requirements.txt

# ------------------------------------------------------------------
# Codigo do bot + template Android
# ------------------------------------------------------------------
COPY bot.py .
COPY android_template ./android_template

RUN chmod +x ./android_template/gradlew

# Keystore e variaveis sensiveis NAO vao na imagem - sao montadas/
# passadas em tempo de execucao (ver docker-compose.yml ou `docker run -e`)

CMD ["python3", "bot.py"]
