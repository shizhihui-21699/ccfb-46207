package exchange.gateway.authz.test

import exchange.gateway.authz._

/**
 * 核心回归：还原审计发现的事故形态——授权用 find 部分命中、路由用整串匹配，
 * 带后缀的路径两边结论不同。本套件证明新引擎在任何后缀下结论唯一且安全。
 */
object AnchorSemanticsSpec extends MiniSuite {

  private val rules = Vector(
    Rule("R-TRADER", Set(Method.POST), "/api/v1/order(/.*)?", Some("trader"), 100, 0),
    Rule("R-PUBLIC", Set(Method.GET), "/health", None, 50, 1)
  )
  private val (authz, _) = Authorizer.build(rules) match {
    case Right(v) => v
    case Left(e)  => throw new AssertionError("装配失败: " + e)
  }
  private val guard = new GatewayGuard(authz, new PathNormalizer())

  override val tests: Seq[(String, () => Unit)] = Seq(
    ("事故复现对比：旧 find 语义会误放行，新全串语义拒绝后缀路径", () => {
      // 旧实现等价物：Pattern.compile("/api/v1/order").matcher(path).find()
      val oldFind = java.util.regex.Pattern
        .compile("/api/v1/order")
        .matcher("/api/v1/order/../admin")
        .find()
      check(oldFind, "旧 find 确实部分命中（这就是漏洞前提）")

      // 新引擎：点段直接在规范化阶段拒绝，根本到不了匹配
      val attacked = authz.authorize(Method.POST, "/api/v1/order/../admin/secret")
      eq(attacked.allowed, false)
      eq(attacked.reason, "DENY_NORMALIZATION_FAILED:DOT_SEGMENT")
    }),
    ("带任意后缀的路径不会部分命中交易员规则", () => {
      // 注意：? 之后是 query，规范化阶段会被剥离，因此 /order?x=y 命中
      // /api/v1/order 是正确行为；真正的后缀绕过是路径段本身的变形
      val suffixes = Seq(
        "/api/v1/orderX",
        "/api/v1/order.bak",
        "/api/v1/order/../../admin",
        "/api/v1/order%2f..%2fadmin"
      )
      suffixes.foreach { p =>
        val r = authz.authorize(Method.POST, p)
        check(!r.allowed, s"后缀路径必须被拒绝: $p -> ${r.reason}")
      }
    }),
    ("规则显式允许的子路径正常命中，证明不是一刀切拒绝", () => {
      val ok = authz.authorize(Method.POST, "/api/v1/order/123/items")
      eq(ok.allowed, true)
      eq(ok.matchedRule.get, "R-TRADER")
      eq(ok.requiredRole.get, "trader")
    }),
    ("带锚点与不带锚点的规则编译后判定完全一致", () => {
      val anchored = Rule("A1", Set(Method.ANY), "^/health$", None, 0, 0)
      val bare = Rule("A2", Set(Method.ANY), "/health", None, 0, 0)
      val engAnchored = Authorizer.build(Vector(anchored)).toOption.get._1
      val engBare = Authorizer.build(Vector(bare)).toOption.get._1
      Seq("/health", "/health/", "/healthx", "x/health", "/health?x=1").foreach { p =>
        val r1 = engAnchored.authorize(Method.GET, p)
        val r2 = engBare.authorize(Method.GET, p)
        eq(r1.allowed, r2.allowed, s"两条等价规则对 $p 结论必须相同")
      }
      eq(engBare.authorize(Method.GET, "/health").allowed, true)
      eq(engBare.authorize(Method.GET, "/health/x").allowed, false)
    }),
    ("$ 的行尾歧义被消除：结尾换行不能冒充匹配", () => {
      // Java 的 $ 不开 MULTILINE 也接受结尾单个换行；\z 不接受。
      // 规则 /health 编译为 \A/health\z，带 %0a 的路径在规范化阶段即被拒
      val r = authz.authorize(Method.GET, "/health%0a")
      eq(r.allowed, false)
      eq(r.reason, "DENY_NORMALIZATION_FAILED:NUL_OR_CONTROL")
    }),
    ("内部锚点规则在编译期报错，不进入运行期", () => {
      val bad = Rule("BAD", Set(Method.ANY), "/a/^/b", None, 0, 0)
      val out = Authorizer.build(Vector(bad))
      check(out.isLeft, "内部锚点必须阻断装配")
      check(leftValue(out).contains("内部出现锚点"), leftValue(out))
    }),
    ("授权与路由共用同一结论：GatewayGuard 的 handlerKey 即命中规则 id", () => {
      val d1 = guard.decide(Method.POST, "/api/v1/order/9")
      eq(d1.allowed, true)
      eq(d1.handlerKey.get, "R-TRADER")
      eq(d1.canonicalPath, "/api/v1/order/9")

      val d2 = guard.decide(Method.POST, "/api/v1/order/9?debug=1")
      eq(d2.allowed, true)
      eq(d2.canonicalPath, "/api/v1/order/9")

      val d3 = guard.decide(Method.DELETE, "/api/v1/order/9")
      // 路径命中但方法不允许 -> 无规则命中 -> 拒绝，路由拿不到 handler
      eq(d3.allowed, false)
      eq(d3.handlerKey, None)
    }),
    ("无命中默认拒绝（fail-closed 默认值）", () => {
      val r = authz.authorize(Method.GET, "/nowhere")
      eq(r.allowed, false)
      eq(r.reason, "DENY_NO_RULE_MATCHED")
    }),
    ("Scala 三种正则用法的语义差异被显式锁定（文档化回归）", () => {
      val regex = "/api/v1/order".r
      val target = "/api/v1/order.bak"
      // 1) Regex 提取 = 部分查找：会命中（旧漏洞来源）
      check(regex.findFirstIn(target).isDefined, "findFirstIn 是部分匹配")
      // 2) String.matches / Matcher.matches = 整串：不命中
      check(!target.matches("/api/v1/order"), "String.matches 是整串匹配")
      // 3) 新引擎：与整串匹配同向，且锚点由编译器强制
      eq(authz.authorize(Method.POST, target).allowed, false)
    })
  )
}
