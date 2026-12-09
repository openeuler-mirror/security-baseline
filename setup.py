#!/usr/bin/env python3
"""security-baseline 安装配置(Python 包安装)。

用法:
  python3 setup.py install          # 安装到系统
  python3 setup.py develop          # 开发模式安装
  python3 setup.py sdist            # 构建源码分发包
  python3 setup.py bdist_wheel      # 构建轮子包
  pip3 install .                    # 安装到系统
  pip3 install -e .                 # 开发模式安装
"""
from setuptools import setup, find_packages
import os

# 读取 README.md 作为长描述
with open('README.md', 'r', encoding='utf-8') as f:
    long_description = f.read()

# 读取 requirements.txt 作为依赖
with open('requirements.txt', 'r', encoding='utf-8') as f:
    requirements = [line.strip() for line in f if line.strip() and not line.startswith('#')]

# 读取 requirements-dev.txt 作为开发依赖
with open('requirements-dev.txt', 'r', encoding='utf-8') as f:
    dev_requirements = [line.strip() for line in f if line.strip() and not line.startswith('#')]

# 版本号: 权威源是 sb_base/cli/main.py 的 VERSION 常量("主-修订"完整形式);
# 回退从 security-baseline.spec 的 Version: 字段提取(仅主版本, 无修订号)。
version = None
_version_file = os.path.join('security-baseline', 'sb_base', 'cli', 'main.py')
if os.path.exists(_version_file):
    with open(_version_file, 'r', encoding='utf-8') as f:
        for line in f:
            if line.startswith('VERSION'):
                version = line.split('=', 1)[1].strip().strip('"').strip("'")
                break
if version is None and os.path.exists('security-baseline.spec'):
    with open('security-baseline.spec', 'r', encoding='utf-8') as f:
        for line in f:
            if line.startswith('Version:'):
                version = line.split(':', 1)[1].strip()
                break
if version is None:
    version = '0.1.1'  # 最终兜底(不应到达: main.py 与 spec 均在仓库内)

setup(
    # 包名
    name='security-baseline',
    # 版本号
    version=version,
    # 描述
    description='Linux 系统安全基线加固工具',
    # 长描述(README.md)
    long_description=long_description,
    # 长描述格式(markdown)
    long_description_content_type='text/markdown',
    # 作者
    author='wukaishun',
    # 作者邮箱
    author_email='wuksh@chinatelecom.cn',
    # 维护者
    maintainer='wukaishun',
    # 维护者邮箱
    maintainer_email='wuksh@chinatelecom.cn',
    # 项目主页
    url='https://gitlab.ctyun.cn/security/security-baseline',
    # 下载地址
    download_url='https://gitlab.ctyun.cn/security/security-baseline/-/archive/master/security-baseline-master.tar.gz',
    # 项目分类
    classifiers=[
        # 开发状态(4 - Beta)
        'Development Status :: 4 - Beta',
        # 目标受众(系统管理员)
        'Intended Audience :: System Administrators',
        # 许可证(Apache 2.0)
        'License :: OSI Approved :: Apache Software License',
        # 操作系统(POSIX Linux)
        'Operating System :: POSIX :: Linux',
        # 编程语言(Python 3)
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.6',
        'Programming Language :: Python :: 3.7',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Programming Language :: Python :: 3.12',
        # 主题(系统/安全/监控)
        'Topic :: System :: Systems Administration',
        'Topic :: Security',
        'Topic :: System :: Monitoring',
        'Topic :: System :: Networking',
        'Topic :: System :: Logging',
        'Topic :: System :: Operating System',
        'Topic :: System :: Operating System Kernels :: Linux',
    ],
    # 关键词
    keywords='security, baseline, hardening, linux, system, administration, monitoring, alert, notification, snapshot, report, policy, audit',
    # 项目 URL
    project_urls={
        'Documentation': 'https://gitlab.ctyun.cn/security/security-baseline/-/blob/master/README.md',
        'Source': 'https://gitlab.ctyun.cn/security/security-baseline',
        'Tracker': 'https://gitlab.ctyun.cn/security/security-baseline/-/issues',
        'Changelog': 'https://gitlab.ctyun.cn/security/security-baseline/-/blob/master/CHANGELOG.md',
    },
    # Python 版本要求(3.6+)
    python_requires='>=3.6',
    # 依赖(零依赖设计, 仅 Python 标准库)
    install_requires=requirements,
    # 开发依赖
    extras_require={
        'dev': dev_requirements,
    },
    # 包(自动发现): 拆分后为 sb_base/sb_extra/sb_improve/sb_site 4 个子包,
    # 位于 security-baseline/ 源码目录下; 该目录名含连字符不是合法 Python 包名,
    # 用 package_dir 映射为合法包名 security_baseline 后由 find_packages 发现。
    packages=find_packages(
        where='security-baseline',
        exclude=['tests', 'tests.*', 'doc', 'doc.*', 'examples', 'examples.*']),
    package_dir={'security_baseline': 'security-baseline'},
    # 包数据(包含非 Python 文件)
    package_data={
        'security-baseline': [
            'security-baseline.cfg.example',
            'alert_config.json.example',
            'policy.json.example',
        ],
    },
    # 数据文件(安装到系统目录)
    data_files=[
        ('/etc/security-baseline', [
            'config/security-baseline.cfg.example',
            'config/alert_config.json.example',
            'config/policy.json.example',
        ]),
        ('/var/log/security-baseline', [
            'logs/.gitkeep',
        ]),
        ('/var/lib/security-baseline/snapshots', [
            'data/.gitkeep',
        ]),
        ('/usr/share/doc/security-baseline', [
            'README.md',
            'CHANGELOG.md',
            'CONTRIBUTING.md',
            'SECURITY.md',
            'CODE_OF_CONDUCT.md',
            'MAINTAINERS.md',
            'ROADMAP.md',
            'CONTRIBUTORS.md',
            'SUPPORT.md',
            'ACKNOWLEDGMENTS.md',
            'LICENSE',
        ]),
        # 注: man page(doc/security-baseline.8)尚未编写, 暂不安装;
        # 编写后恢复 ('/usr/share/man/man8', ['doc/security-baseline.8'])。
    ],
    # 入口脚本: launcher 负责把 4 个子包目录加入 sys.path 并委托 main.py 运行
    # (main.py 是脚本式 __main__ 块而非 def main(), 无法用 console_scripts 入口点,
    #  故以 scripts 方式安装 launcher; 路径含连字符目录用相对源码路径)。
    scripts=[
        'security-baseline/security-baseline-launcher',
    ],
    # 平台(Linux)
    platforms=['Linux'],
    # 许可证(Apache 2.0)
    license='Apache License 2.0',
    # 是否 zip 安全(否)
    zip_safe=False,
)
