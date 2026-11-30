package exchange.gateway.authz.test

import exchange.gateway.authz._
import scala.io.Source

/**
 * 黄金回放：迁移闸门。
 *
 * 迁移现网几百条规则时，把线上规则导出为 rules.txt、把采样流量的期望结论
 * 固化为 golden.csv，本测试逐行比对。任何一条正常判定变化都会让构建失败，
 * 绕过形态则要求稳定拒绝。规则或期望变更必须走显式的基线评审，不能悄悄漂移。
 */
object GoldenReplaySpec extends MiniSuite {

  private def resource(name: String): String = {
    val url = getClass.getClassLoader.getResource(name)
    if (url == null) throw new AssertionError(s"测试资源缺失: $name")
    val src = Source.fromURL(url, "UTF-8")
    try src.mkString
    finally src.close()
  }

  private val rules = RuleLoader
    .parse(resource("rules.txt").linesIterator.toVector)
    .toOption
    .getOrElse(throw new AssertionError("规则文件解析失败"))
  private val (authz, lint) = Authorizer.build(rules) match {
    case Right(v) => v
    case Left(e)  => throw new AssertionError("规则装配失败: " + e)
  }

  private val cases: Seq[(Int, Method, String, String)] =
    resource("golden.csv").linesIterator.zipWithIndex.toVector.flatMap {
      case (raw, idx) =>
        val line = raw.trim
        if (line.isEmpty || line.startsWith("#")) None
        else {
          val cols = line.split(",", 3)
          if (cols.length != 3)
            throw new AssertionError(s"golden.csv 第 ${idx + 1} 行格式错误: $line")
          val method = Method.parse(cols(0)).getOrElse(
            throw new AssertionError(s"golden.csv 第 ${idx + 1} 行未知方法")
          )
          Some((idx + 1, method, cols(1), cols(2)))
        }
    }

  override val tests: Seq[(String, () => Unit)] = Seq(
    ("规则规模与加载正确性", () => {
      check(rules.size >= 14, s"规则数量异常: ${rules.size}")
      // 现网规则集不应产生阻断级 lint
      check(!lint.exists(_.severity == LintSeverity.Error), lint.toString)
    }),
    ("黄金基线逐行比对（正常判定不变 + 绕过稳定拒绝）", () => {
      val failures = Vector.newBuilder[String]
      cases.foreach {
        case (lineNo, method, path, expectation) =>
          val result = authz.authorize(method, path)
          expectation match {
            case "DENY" =>
              if (result.allowed)
                failures += s"第$lineNo 行: $method $path 期望拒绝但放行(${result.matchedRule})"
            case deny if deny.startsWith("DENY:") =>
              val reasonPrefix = deny.substring("DENY:".length)
              if (result.allowed || !result.reason.startsWith(reasonPrefix))
                failures += s"第$lineNo 行: $method $path 期望 $deny 实际 ${result.reason}"
            case allow if allow.startsWith("ALLOW:") =>
              val ruleId = allow.substring("ALLOW:".length)
              if (!result.allowed || result.matchedRule.forall(_ != ruleId))
                failures += s"第$lineNo 行: $method $path 期望 $allow 实际 allowed=${result.allowed} rule=${result.matchedRule}"
            case other =>
              failures += s"第$lineNo 行: 无法识别的期望 $other"
          }
      }
      val all = failures.result()
      check(all.isEmpty, all.mkString("\n"))
    }),
    ("规则集评估顺序稳定性：重复跑结论一致（确定性）", () => {
      val paths = cases.map(_._3)
      val first = paths.map(p => authz.authorize(Method.GET, p).matchedRule)
      (1 to 5).foreach { _ =>
        val again = paths.map(p => authz.authorize(Method.GET, p).matchedRule)
        eq(again, first, "重复评估结论必须一致")
      }
    }),
    ("规模冒烟：500 条规则下判定延迟可控（纯内存匹配，无 IO）", () => {
      val many = (0 until 500).map { i =>
        Rule(
          id = s"BULK-$i",
          methods = Set(Method.ANY),
          pattern = s"/bulk/$i(/.*)?",
          role = Some("trader"),
          priority = i,
          index = i
        )
      }
      val (big, _) = Authorizer.build(many).toOption.get
      val warm = big.authorize(Method.GET, "/bulk/499/x")
      eq(warm.matchedRule.get, "BULK-499")
      val start = System.nanoTime()
      var count = 0
      (0 until 10000).foreach { k =>
        if (big.authorize(Method.GET, s"/bulk/${k % 500}/item").allowed) count += 1
      }
      val elapsedMs = (System.nanoTime() - start) / 1000000
      eq(count, 10000)
      check(elapsedMs < 5000, s"万次判定耗时 ${elapsedMs}ms 超出预期")
    })
  )
}
