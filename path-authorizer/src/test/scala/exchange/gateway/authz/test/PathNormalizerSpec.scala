package exchange.gateway.authz.test

import exchange.gateway.authz._

object PathNormalizerSpec extends MiniSuite {
  private val nz = new PathNormalizer()
  private val permissive = new PathNormalizer(
    NormalizerConfig(collapseEmptySegments = true)
  )

  override val tests: Seq[(String, () => Unit)] = Seq(
    ("普通绝对路径原样保留", () => {
      eq(nz.normalize("/api/v1/order").toOption.get, "/api/v1/order")
    }),
    ("query 与 fragment 在解码前剥离", () => {
      eq(nz.normalize("/api/v1/order?x=1&y=2#frag").toOption.get, "/api/v1/order")
      // query 里的 %2f 绝不能影响路径段切分
      eq(nz.normalize("/api/v1/order?next=%2fadmin").toOption.get, "/api/v1/order")
    }),
    ("百分号解码按段进行，编码中文与明文等价", () => {
      eq(nz.normalize("/api/%E6%9C%9F%E8%B4%A7/x").toOption.get, "/api/期货/x")
      eq(nz.normalize("/api/期货/x").toOption.get, "/api/期货/x")
    }),
    ("编码斜杠 %2F 拒绝（防止伪造分隔符的越权访问）", () => {
      val r = nz.normalize("/api/%2Fadmin/secret")
      check(r.isLeft, "应返回 Left")
      eq(leftValue(r).code, "ENCODED_SEPARATOR")
    }),
    ("小写 %2f 与编码反斜杠 %5c 同样拒绝", () => {
      eq(leftValue(nz.normalize("/a/%2f/b")).code, "ENCODED_SEPARATOR")
      eq(leftValue(nz.normalize("/a/%5Cb")).code, "ENCODED_SEPARATOR")
    }),
    ("先解码后切段的攻击面被关闭：%2e%2e 与明文 .. 都按点段拒绝", () => {
      // %2e%2e 解码后是 ".."，必须按点段拒绝
      eq(leftValue(nz.normalize("/api/%2e%2e/secret")).code, "DOT_SEGMENT")
      eq(leftValue(nz.normalize("/api/../secret")).code, "DOT_SEGMENT")
      eq(leftValue(nz.normalize("/a/./b")).code, "DOT_SEGMENT")
    }),
    ("畸形百分号编码 fail-closed", () => {
      eq(leftValue(nz.normalize("/api/%zz")).code, "BAD_PERCENT_ENCODING")
      eq(leftValue(nz.normalize("/api/%2")).code, "BAD_PERCENT_ENCODING")
      eq(leftValue(nz.normalize("/api/%")).code, "BAD_PERCENT_ENCODING")
    }),
    ("非法 UTF-8 字节序列拒绝而不是替换字符", () => {
      eq(leftValue(nz.normalize("/api/%ff%fe")).code, "BAD_PERCENT_ENCODING")
    }),
    ("NUL 与控制字符拒绝", () => {
      eq(leftValue(nz.normalize("/api/%00")).code, "NUL_OR_CONTROL")
      eq(leftValue(nz.normalize("/api/a%0ab")).code, "NUL_OR_CONTROL")
    }),
    ("明文反斜杠拒绝（避免与正斜杠混淆的规范化分歧）", () => {
      eq(leftValue(nz.normalize("/api\\admin")).code, "BACKSLASH")
    }),
    ("重复斜杠默认拒绝", () => {
      eq(leftValue(nz.normalize("/api//admin")).code, "EMPTY_SEGMENT")
    }),
    ("重复斜杠在兼容模式下合并", () => {
      eq(permissive.normalize("/api//admin").toOption.get, "/api/admin")
      eq(permissive.normalize("///api").toOption.get, "/api")
    }),
    ("结尾斜杠默认保留，根路径不被误判为空段", () => {
      eq(nz.normalize("/api/order/").toOption.get, "/api/order/")
      eq(nz.normalize("/").toOption.get, "/")
    }),
    ("增补字符（代理对）字面量与百分号编码都能正确往返", () => {
      // 😀 的 UTF-8 编码为 F0 9F 98 80
      eq(nz.normalize("/api/%F0%9F%98%80/x").toOption.get, "/api/😀/x")
      eq(nz.normalize("/api/😀/x").toOption.get, "/api/😀/x")
    }),
    ("相对路径与空路径拒绝", () => {
      eq(leftValue(nz.normalize("api/order")).code, "EMPTY_PATH")
      eq(leftValue(nz.normalize("")).code, "EMPTY_PATH")
    }),
    ("超长路径拒绝", () => {
      val small = new PathNormalizer(NormalizerConfig(maxPathLength = 8))
      eq(leftValue(small.normalize("/api/long/path")).code, "TOO_LONG")
    }),
    ("加号在 path 中是字面量，不转空格", () => {
      eq(nz.normalize("/api/a+b").toOption.get, "/api/a+b")
    })
  )
}
