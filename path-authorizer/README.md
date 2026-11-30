# path-authorizer —— 按路径规则授权模块（Scala 2.13 / 零运行时第三方依赖）

期货交易所接口网关的路径授权组件。针对审计发现的事故重建：**授权侧用 `find`
做部分命中、路由侧用整串匹配，带后缀的路径两边结论不同，导致权限绕过**。
本模块从结构上消除该类双结论问题，并保证现网几百条规则的正常判定结果不变。

## 一、三个核心难点的处理

### 1. 正则三种用法的锚点语义被统一为唯一一种

Scala/JDK 里同一个正则有三种语义不同的用法，正是事故温床：

| 用法 | 语义 | 风险 |
|---|---|---|
| `regex.findFirstIn(s)` / `Matcher.find()` | 部分查找，任意位置命中即可 | 规则 `/order` 会被 `/order.bak` 命中 |
| `s.matches(r)` / `Matcher.matches()` | 整串匹配 | 与路由一致，但依赖规则自带锚点 |
| `"r".r.unapplySeq` 模式匹配 | 部分查找 | 与 find 同坑 |

本模块的做法（见 `RuleCompiler`）：

- 规则编写者写不写 `^...$` 都可以，编译器剥掉首尾锚点后统一套上
  **`\A ... \z`**（绝对起点/终点）。不用 `$`：Java 正则中 `$` 在 MULTILINE
  下匹配行尾，且即使不开 MULTILINE 也接受结尾单个换行符（`/health\n` 歧义）。
- 规则**内部**出现 `^`/`$` 直接判配置错误，启动阻断，绝不猜测意图。
- 全系统只有 `Authorizer.matches` 一个匹配入口，`GatewayGuard` 让路由与授权
  共享同一份结论（命中规则 id 即路由 handlerKey），路由层不再自己匹配。

### 2. 解码与规范化的先后顺序（顺序本身就是安全属性）

处理管线（见 `PathNormalizer`，顺序不可调整）：

1. **先**按原始字符剥离 `?query`、`#fragment`（此时 `?#` 一定是语法分隔符）
2. 长度上限、绝对路径校验、明文反斜杠检查
3. 按 `/` 切段（**先切段后解码**，否则 `%2F` 解码出的 `/` 会伪造层级）
4. 段内检查编码分隔符 `%2F`/`%5C`（大小写不敏感）→ 直接拒绝
5. 逐段百分号解码，严格 UTF-8（非法字节序列报错，**不用替换字符**，避免
   授权与下游视图不一致）；`+` 在 path 中是字面加号
6. 解码后检查 NUL/控制字符、`.`/`..` 段（拒绝而非 RFC3986 静默改写，避免
   授权视图与路由视图分叉）、空段（重复斜杠默认拒绝，可配置合并）
7. 用解码后的逻辑段重建唯一 canonicalPath，授权与路由都只认它

关键后果：`/api/%E6%9C%9F` 与 `/api/期` 规范化后相同；`/a/%2f../b` 在解码前
就因编码分隔符被拒；增补字符（emoji 代理对）按整段 UTF-8 编码，不会损坏。

### 3. 规则优先级（完全确定，不依赖 Map 迭代序）

- `priority` 数值大的优先；同优先级按配置声明顺序 `index`
- 先过滤 HTTP 方法（`ANY` 为通配），再按上述顺序 **first-match-wins**
- 规则在引擎构造时一次性排序、Pattern 一次性编译，运行期零排序、零 IO
- 重复规则 id、编译失败、内部锚点等问题在启动期即阻断（fail-fast）

## 二、Fail-closed 边界

下列情况全部拒绝并在 `reason`/审计中记录原因码，绝不放行：

- 规范化失败：`EMPTY_PATH` / `BAD_PERCENT_ENCODING` / `ENCODED_SEPARATOR` /
  `NUL_OR_CONTROL` / `DOT_SEGMENT` / `BACKSLASH` / `EMPTY_SEGMENT` / `TOO_LONG`
- 无任何规则命中：`DENY_NO_RULE_MATCHED`
- 路径命中但 HTTP 方法不匹配：视为无命中拒绝

启动期 lint 只产生 Warning（规则遮蔽 `RULE_SHADOWED`、锚点归一化
`ANCHOR_NORMALIZED`、ReDoS 启发式 `POSSIBLE_REDOS`），可通过
`failOnLintWarning` 切换为阻断；编译错误和重复 id 永远阻断。

## 三、保证「几百条规则判定不变」的迁移闸门

`src/test/resources/` 下：

- `rules.txt`：线上规则导出后的规则文件（本仓库为示例，迁移时整体替换）
- `golden.csv`：采样流量 + 期望结论（`ALLOW:规则id` 或 `DENY`）

`GoldenReplaySpec` 逐行比对：任何一条**正常判定**变化都会让构建失败；
历史绕过形态要求稳定拒绝（这是新增安全基线，不兼容旧的错误放行）。
迁移流程：

1. 导出现网规则 → `rules.txt`，加载器对坏行带行号报错，先修数据
2. 回放线上采样流量，用旧系统结论生成 `golden.csv` 的正常判定部分
3. 追加绕过/畸形输入的拒绝基线
4. `sbt test` 全绿方可上线；规则变更走基线评审，不能悄悄漂移

## 四、模块结构

```
src/main/scala/exchange/gateway/authz/
  model.scala          Method / Rule / PathError / AuthzResult / LintFinding
  PathNormalizer.scala 规范化管线（解码顺序、fail-closed 校验）
  RuleCompiler.scala   \A..\z 锚点归一化、编译、启动期 lint
  Authorizer.scala     唯一匹配入口 + 优先级评估 + 默认拒绝
  GatewayGuard.scala   授权/路由共用同一 canonicalPath 与结论的门面
  RuleLoader.scala     文本规则加载器 + 编程式 DSL
  demo/Demo.scala      旧 find 漏洞与新行为的端到端对照
src/test/              39 个测试（零第三方测试框架，自带 mini runner）
```

## 五、常用命令

```bash
# 需要 JDK 17+（本机示例用 homebrew openjdk@21）
export JAVA_HOME=/opt/homebrew/opt/openjdk@21
export PATH="$JAVA_HOME/bin:$PATH"

sbt compile      # 编译
sbt test         # 39 个测试 + 黄金回放
sbt "runMain exchange.gateway.authz.demo.Demo"   # 攻击对照演示
```

## 六、刻意保留的取舍

- **不做静默路径改写**（不实现 RFC3986 remove_dot_segments）：授权组件改写
  路径会制造与路由/下游框架的视图差异，点段直接拒绝最稳。
- **大小写敏感**：路径匹配默认区分大小写，避免 Windows 风格大小写混淆绕过；
  确需宽松的规则应显式声明，而不是全局开关。
- **lint 用启发式而非完整静态分析**：正则的遮蔽与 ReDoS 不可判定，宁可
  Warning 误报也不静默；复杂分析交给外部专用工具。
- **运行期零第三方依赖**：仅用 JDK `java.util.regex`，不引入额外正则引擎，
  避免新引擎与旧系统出现又一套正则方言差异。
