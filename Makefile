# security-baseline Makefile
# 统一构建/测试/部署/清理目标

# 变量定义
PYTHON := python3
PIP := pip3
PYLINT := pylint
PYTEST := pytest
SHELLCHECK := shellcheck
YAMLLINT := yamllint
MARKDOWNLINT := markdownlint
JSONLINT := jsonlint
HADOLINT := hadolint
DOCKER := docker
DOCKER_COMPOSE := docker-compose
RPMBUILD := rpmbuild
GIT := git
PRE_COMMIT := pre-commit

# 目录定义
SRC_DIR := security-baseline
TEST_DIR := tests
DOC_DIR := doc
EXAMPLE_DIR := examples
DIST_DIR := dist
BUILD_DIR := build
REPORT_DIR := $(TEST_DIR)/reports

# 文件定义
SPEC_FILE := security-baseline.spec
DOCKERFILE := Dockerfile
DOCKER_COMPOSE_FILE := docker-compose.yml
README := README.md
CHANGELOG := CHANGELOG.md
LICENSE := LICENSE
VERSION := $(shell grep -oP 'Version:\s+\K[^\s]+' $(SPEC_FILE))

# 默认目标(全部构建)
.PHONY: all
all: clean lint test build

# 安装目标(安装到系统)
.PHONY: install
install:
	$(PYTHON) setup.py install

# 卸载目标(从系统卸载)
.PHONY: uninstall
uninstall:
	$(PIP) uninstall security-baseline -y

# 开发安装目标(开发模式安装)
.PHONY: dev-install
dev-install:
	$(PIP) install -e .

# 依赖安装目标(安装依赖)
.PHONY: deps
deps:
	$(PIP) install -r requirements.txt

# 开发依赖安装目标(安装开发依赖)
.PHONY: dev-deps
dev-deps:
	$(PIP) install -r requirements-dev.txt

# 代码检查目标(运行所有代码质量检查)
.PHONY: lint
lint: lint-python lint-shell lint-yaml lint-markdown lint-json lint-docker

# Python 代码检查目标
.PHONY: lint-python
lint-python:
	$(PYLINT) $(SRC_DIR)/ --rcfile=.pylintrc --output-format=colorized

# Shell 脚本检查目标
.PHONY: lint-shell
lint-shell:
	$(SHELLCHECK) --severity=style $(SRC_DIR)/*.sh

# YAML 文档检查目标
.PHONY: lint-yaml
lint-yaml:
	$(YAMLLINT) -c .yamllint.yml .

# Markdown 文档检查目标
.PHONY: lint-markdown
lint-markdown:
	$(MARKDOWNLINT) -c .markdownlint.json .

# JSON 文档检查目标
.PHONY: lint-json
lint-json:
	$(JSONLINT) -c .jsonlintrc . || true

# Dockerfile 检查目标
.PHONY: lint-docker
lint-docker:
	$(HADOLINT) --config .hadolint.yaml $(DOCKERFILE)

# 测试目标(运行所有测试)
.PHONY: test
test: test-unit test-coverage

# 单元测试目标
.PHONY: test-unit
test-unit:
	$(PYTHON) $(TEST_DIR)/run_tests.py

# 覆盖率测试目标
.PHONY: test-coverage
test-coverage:
	$(PYTHON) $(TEST_DIR)/coverage_report.py --html --output $(REPORT_DIR)/coverage.html
	$(PYTHON) $(TEST_DIR)/coverage_report.py --json --output $(REPORT_DIR)/coverage.json

# 构建目标(构建 RPM 包)
.PHONY: build
build: build-rpm build-docker

# RPM 包构建目标
.PHONY: build-rpm
build-rpm:
	$(RPMBUILD) -ba $(SPEC_FILE)

# Docker 镜像构建目标
.PHONY: build-docker
build-docker:
	$(DOCKER) build -t security-baseline:$(VERSION) -t security-baseline:latest -f $(DOCKERFILE) .

# Docker Compose 构建目标
.PHONY: build-compose
build-compose:
	$(DOCKER_COMPOSE) -f $(DOCKER_COMPOSE_FILE) build

# 部署目标(部署到生产环境)
.PHONY: deploy
deploy: deploy-rpm deploy-docker deploy-compose

# RPM 包部署目标
.PHONY: deploy-rpm
deploy-rpm:
	yum install -y $(DIST_DIR)/security-baseline-$(VERSION)-*.noarch.rpm

# Docker 镜像部署目标
.PHONY: deploy-docker
deploy-docker:
	$(DOCKER) run -d --name security-baseline -p 8080:8080 security-baseline:latest

# Docker Compose 部署目标
.PHONY: deploy-compose
deploy-compose:
	$(DOCKER_COMPOSE) -f $(DOCKER_COMPOSE_FILE) up -d

# 清理目标(清理构建产物)
.PHONY: clean
clean: clean-build clean-dist clean-test clean-cache clean-logs

# 构建产物清理目标
.PHONY: clean-build
clean-build:
	rm -rf $(BUILD_DIR)/
	rm -rf $(DIST_DIR)/
	rm -rf *.egg-info/

# 分发产物清理目标
.PHONY: clean-dist
clean-dist:
	rm -rf $(DIST_DIR)/
	rm -rf *.rpm
	rm -rf *.tar.gz
	rm -rf *.zip

# 测试产物清理目标
.PHONY: clean-test
clean-test:
	rm -rf $(REPORT_DIR)/
	rm -rf .coverage
	rm -rf .coverage.*
	rm -rf .pytest_cache/
	rm -rf .tox/
	rm -rf .nox/
	rm -rf htmlcov/
	rm -rf .hypothesis/

# 缓存清理目标
.PHONY: clean-cache
clean-cache:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	find . -type f -name "*.pyo" -delete 2>/dev/null || true
	find . -type f -name "*.pyd" -delete 2>/dev/null || true
	find . -type f -name "*.so" -delete 2>/dev/null || true

# 日志清理目标
.PHONY: clean-logs
clean-logs:
	rm -rf logs/
	rm -rf *.log
	rm -rf /var/log/security-baseline/*.log 2>/dev/null || true

# 版本号更新目标(更新版本号)
.PHONY: version
version:
	@echo "Current version: $(VERSION)"
	@echo "Usage: make version-patch|version-minor|version-major"

# 修订号更新目标(更新修订号)
.PHONY: version-patch
version-patch:
	bump2version patch

# 次版本号更新目标(更新次版本号)
.PHONY: version-minor
version-minor:
	bump2version minor

# 主版本号更新目标(更新主版本号)
.PHONY: version-major
version-major:
	bump2version major

# 发布目标(发布新版本)
.PHONY: release
release: clean lint test build deploy
	@echo "Released version $(VERSION)"

# 预提交钩子安装目标
.PHONY: pre-commit-install
pre-commit-install:
	$(PRE_COMMIT) install

# 预提交钩子运行目标
.PHONY: pre-commit-run
pre-commit-run:
	$(PRE_COMMIT) run --all-files

# 帮助目标(显示帮助信息)
.PHONY: help
help:
	@echo "security-baseline Makefile"
	@echo ""
	@echo "Usage:"
	@echo "  make [target]"
	@echo ""
	@echo "Targets:"
	@echo "  all              全部构建(clean + lint + test + build)"
	@echo "  install          安装到系统"
	@echo "  uninstall        从系统卸载"
	@echo "  dev-install      开发模式安装"
	@echo "  deps             安装依赖"
	@echo "  dev-deps         安装开发依赖"
	@echo "  lint             运行所有代码质量检查"
	@echo "  lint-python      Python 代码检查"
	@echo "  lint-shell       Shell 脚本检查"
	@echo "  lint-yaml        YAML 文档检查"
	@echo "  lint-markdown    Markdown 文档检查"
	@echo "  lint-json        JSON 文档检查"
	@echo "  lint-docker      Dockerfile 检查"
	@echo "  test             运行所有测试"
	@echo "  test-unit        单元测试"
	@echo "  test-coverage    覆盖率测试"
	@echo "  build            构建 RPM 包和 Docker 镜像"
	@echo "  build-rpm        构建 RPM 包"
	@echo "  build-docker     构建 Docker 镜像"
	@echo "  build-compose    构建 Docker Compose"
	@echo "  deploy           部署到生产环境"
	@echo "  deploy-rpm       部署 RPM 包"
	@echo "  deploy-docker    部署 Docker 镜像"
	@echo "  deploy-compose   部署 Docker Compose"
	@echo "  clean            清理构建产物"
	@echo "  clean-build      清理构建产物"
	@echo "  clean-dist       清理分发产物"
	@echo "  clean-test       清理测试产物"
	@echo "  clean-cache      清理缓存"
	@echo "  clean-logs       清理日志"
	@echo "  version          显示当前版本号"
	@echo "  version-patch    更新修订号"
	@echo "  version-minor    更新次版本号"
	@echo "  version-major    更新主版本号"
	@echo "  release          发布新版本(clean + lint + test + build + deploy)"
	@echo "  pre-commit-install 安装预提交钩子"
	@echo "  pre-commit-run   运行预提交钩子"
	@echo "  help             显示帮助信息"
