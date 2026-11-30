package exchange.gateway.authz

import java.util.regex.{Pattern, PatternSyntaxException}
import scala.annotation.tailrec

/** 已编译规则：Pattern 只编译一次，运行期直接复用。 */
final case class CompiledRule(rule: Rule, pattern: Pattern)

/**
 * 规则编译器与启动期静态检查。
 *
 * 锚点归一化（解决「模式匹配 / 整串匹配 / 查找」三种用法语义不一致的根因）：
 *  - 编写者可以写 ^...$，也可以不写锚点，编译结果完全一致
 *  - 统一锚成 `\A`（绝对起点）和 `\z`（绝对终点）。不用 `$`：Java 正则里
 *    `$` 在 MULTILINE 下匹配行尾，且即使不开 MULTILINE 也接受结尾的单个换行符，
 *    存在 "/trade\n" 之类的语义歧义
 *  - 规则内部出现锚点（如 /a/^/b）直接判配置错误，绝不猜测意图
 *  - 授权与路由共用同一份 CompiledRule、同一个 matches 方法，两边不可能再出现不同结论
 */
final class RuleCompiler(
    maxPatternLength: Int = 4096,
    enableReDosHeuristic: Boolean = true
) {

  /**
   * 编译全部规则并做静态检查。
   *
   * @return 左值为阻断性错误（含规则 id 与原因），右值为 (编译产物, lint 发现)
   */
  def compile(rules: Seq[Rule]): Either[String, (Vector[CompiledRule], Vector[LintFinding])] = {
    if (rules.isEmpty) return Right((Vector.empty, Vector.empty))

    val dupIds = rules.groupBy(_.id).collect { case (id, rs) if rs.size > 1 => id }
    if (dupIds.nonEmpty) return Left(s"规则 id 重复: ${dupIds.mkString(", ")}")

    @tailrec
    def compileAll(
        pending: List[Rule],
        acc: Vector[CompiledRule],
        findings: Vector[LintFinding]
    ): Either[String, (Vector[CompiledRule], Vector[LintFinding])] =
      pending match {
        case Nil => Right((acc, findings))
        case rule :: rest =>
          normalizeAndCompile(rule) match {
            case Left(err) => Left(s"规则 ${rule.id} 编译失败: $err")
            case Right((cr, ruleFindings)) =>
              compileAll(rest, acc :+ cr, findings ++ ruleFindings)
          }
      }

    compileAll(rules.toList, Vector.empty, Vector.empty).map {
      case (compiled, findings) =>
        val shadow = shadowAnalysis(compiled)
        val redos = if (enableReDosHeuristic) compiled.flatMap(redosHeuristic) else Vector.empty
        (compiled, findings ++ shadow ++ redos)
    }
  }

  /**
   * 去掉编写者书写的首尾锚点，套上唯一的全串锚点 \A ... \z。
   * 返回编译产物以及锚点归一化的 lint 提示（让规则作者知道系统改写了什么）。
   */
  private def normalizeAndCompile(
      rule: Rule
  ): Either[String, (CompiledRule, Seq[LintFinding])] = {
    val raw = rule.pattern
    if (raw == null || raw.isEmpty) return Left("空正则")
    if (raw.length > maxPatternLength)
      return Left(s"正则长度 ${raw.length} 超过上限 $maxPatternLength")

    // 内部锚点：剥掉首尾后仍残留 ^ 或 $，说明锚点出现在规则中间，语义可疑
    val body = stripEndAnchor(stripStartAnchor(raw))
    if (body.indexOf('^') >= 0 || body.indexOf('$') >= 0)
      return Left("规则内部出现锚点 ^ 或 $，请移除或改写为明确的全串规则")
    if (body.isEmpty) return Left("剥除锚点后为空正则")

    val findings =
      if (raw.startsWith("^") || raw.endsWith("$"))
        Vector(
          LintFinding(
            LintSeverity.Warning,
            rule.id,
            "ANCHOR_NORMALIZED",
            "规则自带的 ^/$ 锚点已被系统统一替换为 \\A...\\z 全串匹配，行为等价"
          )
        )
      else Vector.empty

    try {
      // 不启用任何宽松 flag：意外空白不会被忽略；路径匹配默认大小写敏感
      val p = Pattern.compile("\\A" + body + "\\z")
      Right((CompiledRule(rule, p), findings))
    } catch {
      case e: PatternSyntaxException => Left(e.getDescription)
    }
  }

  private def stripStartAnchor(s: String): String =
    if (s.startsWith("^")) s.substring(1) else s

  private def stripEndAnchor(s: String): String =
    if (s.endsWith("$")) s.substring(0, s.length - 1) else s

  /**
   * 规则遮蔽分析（保守启发式）：
   * 提取每条规则的字面量前缀，若高优先级（或同优先级先声明）规则的字面前缀
   * 是另一条的前缀，且方法空间有交集，则后者可能永远无法命中，产生 Warning。
   * 启发式可能误报（复杂正则），因此只 Warning 不阻断。
   */
  private def shadowAnalysis(rules: Vector[CompiledRule]): Seq[LintFinding] = {
    val ordered = rules.sortBy(cr => (-cr.rule.priority, cr.rule.index))
    val findings = Vector.newBuilder[LintFinding]
    var i = 0
    while (i < ordered.size) {
      val hi = ordered(i)
      val hiPrefix = literalPrefix(hi.rule.pattern)
      if (hiPrefix.nonEmpty) {
        var j = i + 1
        while (j < ordered.size) {
          val lo = ordered(j)
          if (methodsOverlap(hi.rule, lo.rule)) {
            val loPrefix = literalPrefix(lo.rule.pattern)
            if (loPrefix.startsWith(hiPrefix) && loPrefix != hiPrefix) {
              findings += LintFinding(
                LintSeverity.Warning,
                lo.rule.id,
                "RULE_SHADOWED",
                s"可能被更高优先级规则 ${hi.rule.id} 遮蔽，正常流量下可能永远无法命中"
              )
            }
          }
          j += 1
        }
      }
      i += 1
    }
    findings.result()
  }

  /** 提取正则中从开头到第一个元字符为止的字面量前缀（粗略但够用）。 */
  private def literalPrefix(pattern: String): String = {
    val sb = new StringBuilder
    var i = 0
    var escaped = false
    val body = stripEndAnchor(stripStartAnchor(pattern))
    while (i < body.length) {
      val c = body.charAt(i)
      if (escaped) {
        sb.append(c)
        escaped = false
      } else if (c == '\\') {
        escaped = true
      } else if (isMeta(c)) {
        // 字符类 '[' 本身就在 isMeta 集合里，到这里即停止，无需单独跟踪状态
        return sb.toString
      } else {
        sb.append(c)
      }
      i += 1
    }
    sb.toString
  }

  private def isMeta(c: Char): Boolean =
    c == '.' || c == '*' || c == '+' || c == '?' || c == '(' || c == ')' ||
      c == '[' || c == ']' || c == '{' || c == '}' || c == '|' || c == '^' || c == '$'

  private def methodsOverlap(a: Rule, b: Rule): Boolean =
    a.methods.contains(Method.ANY) || b.methods.contains(Method.ANY) ||
      a.methods.exists(b.methods.contains)

  /**
   * ReDoS 启发式：检测嵌套量词（如 (a+)+、(.*)*）与量词紧跟闭括号的危险形态。
   * 只看最常见的危险形态，复杂回溯分析交给外部专用工具，因此只产生 Warning。
   */
  private def redosHeuristic(cr: CompiledRule): Option[LintFinding] = {
    val s = cr.rule.pattern
    // 每个元素记录对应括号组内是否已经出现过量词
    val groups = scala.collection.mutable.Stack[Boolean]()
    var i = 0
    var escaped = false
    while (i < s.length) {
      val c = s.charAt(i)
      if (escaped) {
        escaped = false
      } else if (c == '\\') {
        escaped = true
      } else if (c == '(') {
        groups.push(false)
      } else if (c == ')') {
        if (groups.nonEmpty) {
          val innerHadQuantifier = groups.pop()
          // 仅当「组内含无界量词」且「组本身被无界量词(+/*)修饰」才告警。
          // 外层 ? 是有界的 0/1 重复，(X+)? 不会指数爆炸，故不告警，避免误报 (/.*)? 这类常见规则
          if (innerHadQuantifier && i + 1 < s.length &&
            (s.charAt(i + 1) == '+' || s.charAt(i + 1) == '*'))
            return Some(redosFinding(cr.rule.id))
          if (groups.nonEmpty && innerHadQuantifier) groups.update(0, true)
        }
      } else if (isQuantifier(c) && groups.nonEmpty) {
        groups.update(0, true)
      }
      i += 1
    }
    None
  }

  private def isQuantifier(c: Char): Boolean = c == '+' || c == '*' || c == '?'

  private def redosFinding(ruleId: String): LintFinding =
    LintFinding(
      LintSeverity.Warning,
      ruleId,
      "POSSIBLE_REDOS",
      "检测到嵌套量词形态，可能存在指数级回溯风险，请人工确认"
    )
}
