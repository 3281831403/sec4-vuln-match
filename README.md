漏洞库里的受影响版本写成范围表达式，匹配器却按字符串比较，一点一零被当成比一点二大：组件清单里明明写着安全版本，报告却仍然把它标记为受影响。本仓库提供一个离线漏洞匹配库，读取漏洞公告中的受影响包名与版本区间，结合语义版本比较、区间开闭、预发布策略和包名归一化，判断组件是否受影响，并支持一次核对多个组件。目标是让安全审计人员在本地快速复核依赖清单，减少误报和漏报。

## 用途

面向离线安全审计的版本匹配组件。漏洞公告给出包名与受影响区间，依赖清单给出组件名和版本，本库负责判断每个组件是否落在受影响范围内。

## 契约

- 版本比较按语义版本逐段数值进行，主版本、次版本、修订号都不能按文本排序。
- 范围表达式支持闭区间与开区间，端点是否包含必须严格生效。
- 预发布版本与正式版本分开处理，策略可以选择允许或拒绝预发布。
- 包名比较前做归一化，大小写与常见分隔符差异不应造成漏配。
- 不在受影响范围内的版本不得报告。
- 批量匹配时每个组件独立计算，不能共享其他组件的结论。

## 不变量

- 版本比较结果与数值序一致。
- 范围内外判定稳定，同一输入重复调用结果不变。

## 接口

```python
from vulnmatch import (
    parse_version,
    compare,
    parse_range,
    in_range,
    check_prerelease,
    match,
    validate_range,
    match_batch,
)
```

版本元组的形态为四元组，依次是主版本、次版本、修订号和预发布标识。

## 使用示例

```python
from vulnmatch import match, match_batch

cve = {
    "id": "CVE-2026-0001",
    "package": "Django",
    "range": "[1.0.0,2.0.0)",
    "prerelease": "deny",
}
component = {"name": "django", "version": "1.5.0"}
print(match(cve, component))

components = [
    {"name": "Django", "version": "1.5.0"},
    {"name": "Django", "version": "3.0.0"},
]
print(match_batch([cve], components))
```

## 测试

```text
python -m pytest tests -q
```

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

