"""WorkBuddy2API-Hub-Portal（独立控制面 + 用户前台）。

网关（``wb_proxy.py``）负责数据面：``/v1/*`` 的模型调用。
本包负责控制面与用户前台：注册、邮箱验证码、按用户开通 API Key、
模型广场、用量看板、月度配额与管理员后台。

两者只通过网关自带的管理面交互（``/panel/login``、``/settings``、
``/settings/save``、``/v1/models``、``/usage/recent``），因此不需要修改
网关源码，也不会把网关的测试矩阵牵连进来。
"""

__version__ = "0.1.0"
