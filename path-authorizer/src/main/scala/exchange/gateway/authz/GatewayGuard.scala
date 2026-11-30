package exchange.gateway.authz

/** 路由决策结果。拒绝时 handlerKey 为 None，调用方应直接返回 403/400，不进入分发。 */
final case class RouteDecision(
    allowed: Boolean,
    handlerKey: Option[String],
    requiredRole: Option[String],
    canonicalPath: String,
    reason: String,
    errorCode: Option[String]
)

/**
 * 网关门面：授权检查与路由分发的唯一共同入口。
 *
 * 旧系统的事故根因是两侧各写一套匹配：授权侧 find（部分命中）、路由侧 matches
 * （整串），带后缀的路径两边结论不同。这里强制两侧共享：
 *   1. 同一个 [[PathNormalizer]] 产出的 canonicalPath
 *   2. 同一个 [[Authorizer.matches]] 全串匹配
 * 路由层不再持有自己的正则匹配逻辑，只根据命中的规则 id 决定下游处理器。
 */
final class GatewayGuard(authorizer: Authorizer, normalizer: PathNormalizer) {

  /**
   * 统一入口。handlerKey 直接采用命中规则 id —— 路由表与授权规则一一对应，
   * 不存在「授权过了但路由没这个接口」或反之的错位。
   */
  def decide(method: Method, requestTarget: String): RouteDecision =
    normalizer.normalize(requestTarget) match {
      case Left(err) =>
        RouteDecision(
          allowed = false,
          handlerKey = None,
          requiredRole = None,
          canonicalPath = "",
          reason = s"DENY_NORMALIZATION_FAILED:${err.code}",
          errorCode = Some(err.code)
        )
      case Right(canonical) =>
        authorizer.matchedRuleFor(method, canonical) match {
          case Some(cr) =>
            RouteDecision(
              allowed = true,
              handlerKey = Some(cr.rule.id),
              requiredRole = cr.rule.role,
              canonicalPath = canonical,
              reason = "MATCH",
              errorCode = None
            )
          case None =>
            RouteDecision(
              allowed = false,
              handlerKey = None,
              requiredRole = None,
              canonicalPath = canonical,
              reason = "DENY_NO_RULE_MATCHED",
              errorCode = Some("NO_RULE_MATCHED")
            )
        }
    }
}
