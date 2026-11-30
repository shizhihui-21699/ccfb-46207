package exchange.gateway.authz

/**
 * 授权引擎。整个系统里路径与正则的比较只允许经过 [[Authorizer.matches]] 这一个入口，
 * 路由分发也复用它，从结构上消灭「部分命中 vs 整串匹配」的双结论问题。
 *
 * 规则评估顺序（完全确定，不依赖 Map 迭代序）：
 *   1. priority 数值大的优先
 *   2. priority 相同，按配置声明顺序（index）
 *   3. 方法不匹配的规则跳过；第一条路径命中的规则生效（first-match-wins）
 *   4. 无任何命中 => 默认拒绝
 *
 * 任何规范化失败、非法输入 => 拒绝（fail-closed），并在 reason 中记录原因。
 */
final class Authorizer(
    compiledRules: Vector[CompiledRule],
    normalizer: PathNormalizer,
    defaultDeny: Boolean = true
) {

  // 引擎构造时排好序，运行期零排序开销；不可变集合保证多线程共享安全
  private val ordered: Vector[CompiledRule] =
    compiledRules.sortBy(cr => (-cr.rule.priority, cr.rule.index))

  /**
   * 唯一的正则匹配语义：全串匹配。
   *
   * 三种 Scala/JDK 用法在此被显式统一，禁止在本模块外再出现 regex.findFirstIn /
   * Pattern.matcher(...).find() 之类的部分匹配：
   *   - Scala "pattern".r.unapplySeq / Regex 提取：部分查找语义
   *   - Scala pattern.r.pattern.matcher(s).matches()：整串匹配，但受 $ 行尾歧义影响
   *   - Java Matcher.find()：部分查找语义
   * 本方法依赖编译期已锚定的 \A...\z，使用 Matcher.matches() 做整串判定，
   * 且规则不含 MULTILINE，结论对任何后缀路径都稳定。
   */
  def matches(compiled: CompiledRule, canonicalPath: String): Boolean =
    compiled.pattern.matcher(canonicalPath).matches()

  /** 授权判定主入口。method 为请求的 HTTP 方法，requestTarget 为 origin-form 路径（可带 query）。 */
  def authorize(method: Method, requestTarget: String): AuthzResult =
    normalizer.normalize(requestTarget) match {
      case Left(err) =>
        // 规范化失败：fail-closed。审计里必须能区分「规则拒绝」与「畸形请求拒绝」
        AuthzResult(
          allowed = false,
          matchedRule = None,
          requiredRole = None,
          reason = s"DENY_NORMALIZATION_FAILED:${err.code}",
          canonicalPath = ""
        )
      case Right(canonical) =>
        evaluate(method, canonical)
    }

  /** 已持有规范路径时的判定入口，供路由侧复用同一份结论（shadow 模式回放也走这里）。 */
  def evaluate(method: Method, canonicalPath: String): AuthzResult = {
    var i = 0
    val n = ordered.size
    while (i < n) {
      val cr = ordered(i)
      if (cr.rule.appliesTo(method) && matches(cr, canonicalPath)) {
        return AuthzResult(
          allowed = true,
          matchedRule = Some(cr.rule.id),
          requiredRole = cr.rule.role,
          reason = "MATCH",
          canonicalPath = canonicalPath
        )
      }
      i += 1
    }
    AuthzResult(
      allowed = !defaultDeny,
      matchedRule = None,
      requiredRole = None,
      reason = if (defaultDeny) "DENY_NO_RULE_MATCHED" else "ALLOW_NO_RULE_MATCHED",
      canonicalPath = canonicalPath
    )
  }

  /** 供路由层复用：返回命中规则（含优先级/角色），而不是自己再匹配一遍。 */
  def matchedRuleFor(method: Method, canonicalPath: String): Option[CompiledRule] = {
    var i = 0
    val n = ordered.size
    while (i < n) {
      val cr = ordered(i)
      if (cr.rule.appliesTo(method) && matches(cr, canonicalPath)) return Some(cr)
      i += 1
    }
    None
  }
}

object Authorizer {

  /** 标准装配入口：编译 + lint，Error 级发现直接阻断启动。 */
  def build(
      rules: Seq[Rule],
      normalizer: PathNormalizer = new PathNormalizer(),
      compiler: RuleCompiler = new RuleCompiler(),
      failOnLintWarning: Boolean = false
  ): Either[String, (Authorizer, Seq[LintFinding])] =
    compiler.compile(rules).flatMap {
      case (compiled, findings) =>
        val hasBlocking = findings.exists(_.severity == LintSeverity.Error)
        if (hasBlocking || (failOnLintWarning && findings.nonEmpty))
          Left(
            "lint 阻断: " + findings
              .map(f => s"[${f.severity}]${f.ruleId}:${f.code}")
              .mkString("; ")
          )
        else
          Right((new Authorizer(compiled, normalizer), findings))
    }
}
