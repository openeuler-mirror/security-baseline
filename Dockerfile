# security-baseline Dockerfile
# 基于 CentOS 7(兼容 RHEL 7/CentOS 7 生产环境)
FROM centos:7

# 维护者信息
LABEL maintainer="security-baseline@ctyun.cn"
LABEL description="security-baseline: Linux 系统安全基线加固工具"
LABEL version="0.1.1-11"

# 安装依赖(Python 3.6+ 与必要工具)
RUN yum install -y \
    python3 \
    python3-pip \
    # 系统工具(进程管理/网络/防火墙/SELinux)
    procps-ng \
    net-tools \
    iproute \
    firewalld \
    libselinux-python3 \
    # 证书工具(证书管理)
    openssl \
    # 压缩工具(报告导出)
    tar \
    gzip \
    # 清理缓存
    && yum clean all \
    && rm -rf /var/cache/yum

# 创建应用目录
WORKDIR /opt/security-baseline

# 复制项目文件
COPY security-baseline/ ./security-baseline/
COPY tests/ ./tests/
COPY doc/ ./doc/
COPY security-baseline.spec .
COPY Makefile .
COPY README.md .
COPY CHANGELOG.md .
COPY CONTRIBUTING.md .
COPY LICENSE .

# 安装应用
RUN make install

# 创建配置目录
RUN mkdir -p /etc/security-baseline \
    && mkdir -p /var/log/security-baseline \
    && mkdir -p /var/lib/security-baseline/snapshots

# 暴露端口(Web 面板默认 8080)
EXPOSE 8080

# 环境变量(包结构拆分后模块在 4 个子包目录, PYTHONPATH 全部加入)
ENV PYTHONPATH=/opt/security-baseline/security-baseline/sb_base:/opt/security-baseline/security-baseline/sb_extra:/opt/security-baseline/security-baseline/sb_improve:/opt/security-baseline/security-baseline/sb_site
ENV SECURITY_BASELINE_CONFIG=/etc/security-baseline/security-baseline.cfg
ENV SECURITY_BASELINE_LOG=/var/log/security-baseline
ENV SECURITY_BASELINE_DATA=/var/lib/security-baseline

# 健康检查(Web 面板探活)
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8080/api/health || exit 1

# 启动命令(Web 面板守护进程模式)
# 用源码树里的 launcher 完整路径: launcher 靠 os.path.dirname(__file__) 定位
# sb_base 等子包目录, 源码树路径下 dirname 恰为源码根(子包在其下), 可正常工作;
# 若用 setup.py 装到 /usr/local/bin 的副本, dirname 下无子包会 exit(1)。
CMD ["python3", "/opt/security-baseline/security-baseline/security-baseline-launcher", "--mode", "web", "--daemon", "--port", "8080"]
