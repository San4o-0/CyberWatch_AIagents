@echo off
chcp 65001 >nul
setlocal EnableExtensions EnableDelayedExpansion

rem ============================================================
rem  CyberWatch - проста перевірка проєкту за файлами.
rem  Запуск:
rem    check-project.bat             - з паузою в кінці (зручно з Проводника)
rem    check-project.bat --no-pause  - без паузи (для автоматизації)
rem  Код виходу: 0 - усі обов'язкові файли на місці, 1 - чогось немає.
rem ============================================================

cd /d "%~dp0"

set "OK=0"
set "MISSING=0"
set "WARN=0"

echo ============================================================
echo  CyberWatch - перевірка файлів проєкту
echo  Корінь: %CD%
echo ============================================================

call :section "Корінь проєкту"
for %%F in (
    "README.md"
    "CHANGELOG.md"
    "EVIDENCE.md"
    "release-manifest.json"
    "docker-compose.yml"
    "docker-compose.lite.yml"
    "docker-compose.dev.yml"
    "docker-compose.engagement.yml"
    ".env.example"
    "mcp.env.example"
) do call :check_file %%F

call :section "Backend"
for %%F in (
    "backend\pyproject.toml"
    "backend\uv.lock"
    "backend\Dockerfile"
    "backend\alembic.ini"
    "backend\app\main.py"
    "backend\app\config.py"
    "backend\app\seed.py"
    "backend\app\db\models.py"
    "backend\migrations\env.py"
    "backend\tests\conftest.py"
) do call :check_file %%F

call :section "MCP-сервери"
for %%F in (
    "backend\mcp_servers\common\env.py"
    "backend\mcp_servers\virustotal\server.py"
    "backend\mcp_servers\urlscan\server.py"
    "backend\mcp_servers\hibp\server.py"
    "backend\mcp_servers\domain\server.py"
    "backend\mcp_servers\username\server.py"
) do call :check_file %%F

call :section "Analyzer"
for %%F in (
    "analyzer\pyproject.toml"
    "analyzer\uv.lock"
    "analyzer\Dockerfile"
    "analyzer\analyzer\main.py"
    "analyzer\analyzer\static.py"
    "analyzer\analyzer\antivirus.py"
    "analyzer\tests\test_static.py"
    "analyzer\tests\test_antivirus.py"
) do call :check_file %%F

call :section "Frontend"
for %%F in (
    "frontend\package.json"
    "frontend\package-lock.json"
    "frontend\vite.config.ts"
    "frontend\tsconfig.json"
    "frontend\Dockerfile"
    "frontend\nginx.conf"
    "frontend\index.html"
    "frontend\src\main.ts"
    "frontend\src\App.vue"
    "frontend\src\router\index.ts"
    "frontend\src\api\client.ts"
    "frontend\src\views\LandingView.vue"
    "frontend\src\views\ChatView.vue"
    "frontend\src\views\LabView.vue"
    "frontend\src\views\AuditView.vue"
    "frontend\src\views\LoginView.vue"
    "frontend\src\views\HistoryView.vue"
    "frontend\src\views\TipsView.vue"
    "frontend\src\views\EngagementView.vue"
) do call :check_file %%F

call :section "Evals"
for %%F in (
    "evals\run.py"
    "evals\live_app_run.py"
    "evals\make_fixtures.py"
    "evals\datasets\urls.jsonl"
    "evals\datasets\messages.jsonl"
    "evals\datasets\intents.jsonl"
    "evals\datasets\injection.jsonl"
    "evals\datasets\hibp.jsonl"
    "evals\recordings\urls.jsonl"
    "evals\recordings\hibp.jsonl"
) do call :check_file %%F

call :section "Дані"
for %%F in (
    "data\README.md"
    "data\snapshot\services.json"
    "data\engagement\roe.example.json"
) do call :check_file %%F

call :section "Документація"
for %%F in (
    "docs\CyberWatch_TZ.pdf"
    "docs\DEMO.md"
    "docs\DEFENSE.md"
    "docs\DOCKER.md"
    "docs\EVAL-REPORT.md"
    "docs\PRODUCTION.md"
    "docs\KEYS.md"
    "docs\adr\0000-template.md"
) do call :check_file %%F

call :section "Локальні налаштування (не обов'язкові для git)"
call :check_optional ".env" ".env.example"
call :check_optional "mcp.env" "mcp.env.example"

echo.
echo ============================================================
echo  Підсумок: OK: !OK! ^| відсутні: !MISSING! ^| попереджень: !WARN!
if !MISSING! gtr 0 (
    echo  Результат: Є ВІДСУТНІ ФАЙЛИ
) else (
    echo  Результат: УСІ ОБОВ'ЯЗКОВІ ФАЙЛИ НА МІСЦІ
)
echo ============================================================

if /i not "%~1"=="--no-pause" pause
if !MISSING! gtr 0 exit /b 1
exit /b 0

:section
echo.
echo --- %~1 ---
exit /b 0

:check_file
set "ITEM=%~1"
if exist "%ITEM%" (
    echo   [OK]      %ITEM%
    set /a OK+=1
) else (
    echo   [MISSING] %ITEM%
    set /a MISSING+=1
)
exit /b 0

:check_optional
set "ITEM=%~1"
if exist "%ITEM%" (
    echo   [OK]      %ITEM%
    set /a OK+=1
) else (
    echo   [WARN]    %ITEM% - немає, скопіюйте з %~2
    set /a WARN+=1
)
exit /b 0
