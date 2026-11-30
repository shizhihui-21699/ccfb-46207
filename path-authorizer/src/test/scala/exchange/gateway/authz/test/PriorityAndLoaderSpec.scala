package exchange.gateway.authz.test

import exchange.gateway.authz._

object PriorityAndLoaderSpec extends MiniSuite {

  override val tests: Seq[(String, () => Unit)] = Seq(
    ("高优先级规则先生效（first-match-wins）", () => {
      val rules = Vector(
        Rule("LOW", Set(Method.ANY), "/api/.*", Some("generic"), priority = 10, index = 0),
        Rule("HIGH", Set(Method.ANY), "/api/special/.*", Some("trader"), priority = 100, index = 1)
      )
      val (eng, _) = Authorizer.build(rules).toOption.get
      val r = eng.authorize(Method.POST, "/api/special/x")
      eq(r.matchedRule.get, "HIGH")
      eq(r.requiredRole.get, "trader")

      val r2 = eng.authorize(Method.POST, "/api/other")
      eq(r2.matchedRule.get, "LOW")
    }),
    ("同优先级按声明顺序，结论确定且与 Map 迭代序无关", () => {
      val rules = Vector(
        Rule("FIRST", Set(Method.ANY), "/api/.*", Some("a"), priority = 50, index = 0),
        Rule("SECOND", Set(Method.ANY), "/api/.*", Some("b"), priority = 50, index = 1)
      )
      val (eng, _) = Authorizer.build(rules).toOption.get
      (1 to 20).foreach { _ =>
        eq(eng.authorize(Method.GET, "/api/x").matchedRule.get, "FIRST")
      }
    }),
    ("方法维度过滤：通配方法与具体方法规则的优先级独立评估", () => {
      val rules = Vector(
        Rule("ANY-RULE", Set(Method.ANY), "/x/.*", Some("any"), priority = 10, index = 0),
        Rule("GET-RULE", Set(Method.GET), "/x/.*", Some("reader"), priority = 100, index = 1)
      )
      val (eng, _) = Authorizer.build(rules).toOption.get
      eq(eng.authorize(Method.GET, "/x/1").requiredRole.get, "reader")
      eq(eng.authorize(Method.POST, "/x/1").requiredRole.get, "any")
    }),
    ("文本加载器解析五列规则并保留声明序号", () => {
      val text = Seq(
        "# 注释行应被忽略",
        "R001 POST,PUT 100 trader /api/v1/order(/.*)?",
        "R002 * 10 - /health",
        "",
        "R003 GET 50 risk /api/v1/risk/.*"
      )
      val rules = RuleLoader.parse(text).toOption.get
      eq(rules.size, 3)
      eq(rules.head.id, "R001")
      eq(rules.head.methods, Set(Method.POST, Method.PUT))
      eq(rules.head.role, Some("trader"))
      eq(rules(1).role, None)
      eq(rules(2).index, 2)
    }),
    ("加载器对非法方法与坏优先级带行号报错", () => {
      val badMethod = RuleLoader.parse(Seq("R1 FROG 1 - /x"))
      check(badMethod.isLeft, "非法方法应报错")
      eq(leftValue(badMethod).line, 1)

      val badPrio = RuleLoader.parse(Seq("R1 GET abc - /x"))
      check(leftValue(badPrio).message.contains("优先级"), "坏优先级应报错")
    }),
    ("重复规则 id 在编译期阻断", () => {
      val rules = Vector(
        Rule("DUP", Set(Method.ANY), "/a", None, 0, 0),
        Rule("DUP", Set(Method.ANY), "/b", None, 0, 1)
      )
      check(Authorizer.build(rules).isLeft, "重复 id 必须阻断")
    }),
    ("lint 发现被遮蔽规则并给出 Warning 但不阻断", () => {
      val rules = Vector(
        Rule("BROAD", Set(Method.ANY), "/api/.*", None, priority = 100, index = 0),
        Rule("NARROW", Set(Method.ANY), "/api/special/.*", None, priority = 10, index = 1)
      )
      val (_, findings) = Authorizer.build(rules).toOption.get
      val shadow = findings.filter(_.code == "RULE_SHADOWED")
      check(shadow.exists(_.ruleId == "NARROW"), "NARROW 应被提示遮蔽")
      eq(shadow.head.severity, LintSeverity.Warning)
    }),
    ("嵌套量词触发 ReDoS 启发式 Warning", () => {
      val rules = Vector(Rule("RE", Set(Method.ANY), "(/[a-z]+)+", None, 0, 0))
      val (_, findings) = Authorizer.build(rules).toOption.get
      check(findings.exists(_.code == "POSSIBLE_REDOS"), findings.toString)
    }),
    ("有界外层量词 (X+)? 不触发 ReDoS 告警（避免现网常见规则被误报）", () => {
      val rules = Vector(Rule("OK", Set(Method.ANY), "/api/v1/order(/.*)?", None, 0, 0))
      val (_, findings) = Authorizer.build(rules).toOption.get
      check(!findings.exists(_.code == "POSSIBLE_REDOS"), findings.toString)
    }),
    ("显式 ^/$ 锚点产生归一化提示且行为不变", () => {
      val rules = Vector(Rule("AN", Set(Method.ANY), "^/ping$", None, 0, 0))
      val (eng, findings) = Authorizer.build(rules).toOption.get
      check(findings.exists(_.code == "ANCHOR_NORMALIZED"), "应产生锚点归一化提示")
      eq(eng.authorize(Method.GET, "/ping").allowed, true)
      eq(eng.authorize(Method.GET, "/ping/x").allowed, false)
    })
  )
}
