package exchange.gateway.authz.demo

import exchange.gateway.authz._

/**
 * 端到端演示：旧实现（find 部分命中）与新模块（全串匹配 + 规范化 + fail-closed）
 * 在同一批攻击样本上的结论对照。运行：sbt "runMain exchange.gateway.authz.demo.Demo"
 */
object Demo {

  private val rules = Vector(
    Rule("R-TRADER", Set(Method.POST), "/api/v1/order(/.*)?", Some("trader"), 100, 0),
    Rule("R-RISK", Set(Method.GET), "/api/v1/risk/.*", Some("risk"), 90, 1),
    Rule("R-HEALTH", Set(Method.GET), "/health", None, 10, 2),
    Rule("R-ADMIN", Set(Method.ANY), "/admin/.*", Some("admin"), 200, 3)
  )

  private val samples = Seq(
    (Method.POST, "/api/v1/order"),
    (Method.POST, "/api/v1/order/123"),
    (Method.POST, "/api/v1/order.bak"),
    (Method.POST, "/api/v1/orderX"),
    (Method.POST, "/api/v1/order/../admin/users"),
    (Method.POST, "/api/v1/order%2f..%2fadmin"),
    (Method.GET, "/api/v1/risk/exposure"),
    (Method.GET, "/health"),
    (Method.GET, "/health%0a"),
    (Method.DELETE, "/api/v1/order/1")
  )

  def main(args: Array[String]): Unit = {
    val normalizer = new PathNormalizer()
    val (authz, lint) = Authorizer.build(rules) match {
      case Right(v) => v
      case Left(e)  => sys.error("规则装配失败（启动即阻断）: " + e)
    }
    val guard = new GatewayGuard(authz, normalizer)

    println("=" * 96)
    println("启动期 lint 发现:")
    if (lint.isEmpty) println("  (无)")
    else lint.foreach(f => println(s"  [${f.severity}] ${f.ruleId} ${f.code}: ${f.message}"))
    println("=" * 96)
    println(f"${"方法"}%-7s ${"请求路径"}%-34s ${"旧find判定"}%-10s ${"新引擎"}%-8s ${"命中规则/原因"}%-28s 规范路径")
    println("-" * 96)

    samples.foreach {
      case (method, target) =>
        // 旧实现等价物：授权侧用 find 做部分命中（漏洞根因）
        val oldVulnerable = rules.exists { r =>
          r.appliesTo(method) &&
          java.util.regex.Pattern.compile(r.pattern).matcher(target).find()
        }
        val d = guard.decide(method, target)
        println(
          f"${method.name}%-7s $target%-34s ${if (oldVulnerable) "放行(漏洞)" else "拒绝"}%-10s " +
          f"${if (d.allowed) "放行" else "拒绝"}%-8s " +
          f"${d.handlerKey.getOrElse(d.reason)}%-28s ${d.canonicalPath}"
        )
    }
    println("=" * 96)
    println("结论：旧 find 在带后缀/穿越路径上误放行；新模块统一全串匹配，畸形输入 fail-closed。")
  }
}
