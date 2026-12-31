# Gerar o APK do Aurum Cofre

Pré-requisitos: Go 1.27.x, JDK 17 e Android SDK com platform 35 e
build-tools 35.0.0.

## 1. Reconstruir a página a partir do código-fonte

```sh
cd src && go vet ./... && go test ./...
cd .. && python3 build.py   # gera cofre-hibrido.html e o asset do Android
```

## 2. Compilar e assinar o APK (sem Gradle)

Crie sua chave de assinatura uma única vez e guarde-a muito bem — sem ela não
dá para publicar atualizações:

```sh
keytool -genkeypair -keystore aurum-cofre-release.jks -alias aurum-cofre \
  -keyalg RSA -keysize 4096 -validity 10000
```

Crie `android/keystore.properties` (nunca vá para o Git):

```properties
storeFile=/caminho/aurum-cofre-release.jks
storePassword=SUA_SENHA
keyAlias=aurum-cofre
keyPassword=SUA_SENHA
```

Depois:

```sh
ANDROID_HOME=/caminho/do/sdk JAVA_HOME=/caminho/do/jdk17 ./build-apk.sh aurum-cofre.apk
```

## Alternativas

- **Android Studio**: abra a pasta `android` e use Build > Build APK(s).
- **GitHub Actions**: envie o repositório; o fluxo "APK" testa, reconstrói a
  página e gera um APK de depuração para teste. APK de depuração é depurável:
  nunca use com dados reais.
