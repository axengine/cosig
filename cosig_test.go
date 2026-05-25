package cosi

import (
	"encoding/hex"
	"testing"

	"go.dedis.ch/kyber/v3"
)

// Test2of3Multisig 演示 2-of-3 多签的完整流程。
//
// 工作原理（CoSi 协议）：
//   签名方程  s_i = r_i + k·a_i，其中 k = Hint(R ‖ A ‖ msg)
//   验证方程  S·G = R + k·A
//
// 2-of-3 下全局公钥只包含实际参与签名的 2 方的公钥之和，
// 因此 2 个部分签名合并后即可通过验证。第 3 方不参与本轮签名。
func Test2of3Multisig(t *testing.T) {
	// ============================================================
	// 第 1 步：生成 3 个密钥对
	// ============================================================
	privkeys := make([][]byte, 3)
	pubkeys := make([][]byte, 3)
	for i := 0; i < 3; i++ {
		seed := []byte{byte(i + 1)}
		privkeys[i] = H(seed)[:32]
		pubkeys[i] = PubkeyFromPrivkey(privkeys[i])
		t.Logf("参与者 %d 公钥: %s", i+1, hex.EncodeToString(pubkeys[i]))
	}

	message := []byte("Hello, 2-of-3 multisig!")

	// ============================================================
	// 场景 A：签名集 {1, 2} —— 参与者 3 离线
	// ============================================================
	t.Run("signers={1,2}", func(t *testing.T) {
		signerIdx := []int{0, 1} // 0-based

		// 第 2 步：2 个签名者的公钥聚合为全局公钥
		var signerPubkeys [][]byte
		for _, i := range signerIdx {
			signerPubkeys = append(signerPubkeys, pubkeys[i])
		}
		globalPubkey := CombineKeys(signerPubkeys)
		t.Logf("全局公钥 (A1+A2): %s", hex.EncodeToString(globalPubkey))

		// 第 3 步：2 个签名者分别生成 nonce 与承诺 R
		nonces := make([]kyber.Scalar, 2)
		commits := make([][]byte, 2)
		for j, i := range signerIdx {
			nonces[j], commits[j] = GetNonce(privkeys[i], message, 0)
			t.Logf("  签名者 %d 承诺 R: %s", i+1, hex.EncodeToString(commits[j]))
		}

		// 第 4 步：合并承诺得到全局 R
		globalR := CombineKeys(commits)
		t.Logf("全局 R (R1+R2): %s", hex.EncodeToString(globalR))

		// 第 5 步：2 个签名者分步签名（各产生 32 字节的 S 标量）
		var partialSigs [][]byte
		for j, i := range signerIdx {
			sig := SignWithPrivkey(message, privkeys[i], globalPubkey, nonces[j], globalR)
			partialSigs = append(partialSigs, sig)
			t.Logf("  签名者 %d 部分签名 S: %s", i+1, hex.EncodeToString(sig))
		}

		// 第 6 步：合并部分签名 → (R ‖ S) 共 64 字节
		sig := CombineSig(globalR, partialSigs)
		t.Logf("完整签名: %s", hex.EncodeToString(sig))

		// 第 7 步：验证
		if err := VerifyCombined(sig, message, globalPubkey); err != nil {
			t.Fatalf("签名验证失败: %v", err)
		}
		t.Log("✓ 2-of-3 签名（{1,2}）验证通过")

		// 第 8 步：篡改检测
		if err := VerifyCombined(sig, []byte("tampered"), globalPubkey); err == nil {
			t.Error("篡改消息后验证应该失败")
		} else {
			t.Logf("✓ 篡改检测正常: %v", err)
		}
	})

	// ============================================================
	// 场景 B：签名集 {1, 3} —— 参与者 2 离线
	// ============================================================
	t.Run("signers={1,3}", func(t *testing.T) {
		signerIdx := []int{0, 2}

		var signerPubkeys [][]byte
		for _, i := range signerIdx {
			signerPubkeys = append(signerPubkeys, pubkeys[i])
		}
		globalPubkey := CombineKeys(signerPubkeys)

		nonces := make([]kyber.Scalar, 2)
		commits := make([][]byte, 2)
		for j, i := range signerIdx {
			nonces[j], commits[j] = GetNonce(privkeys[i], message, 0)
		}
		globalR := CombineKeys(commits)

		var partialSigs [][]byte
		for j, i := range signerIdx {
			sig := SignWithPrivkey(message, privkeys[i], globalPubkey, nonces[j], globalR)
			partialSigs = append(partialSigs, sig)
		}
		sig := CombineSig(globalR, partialSigs)

		if err := VerifyCombined(sig, message, globalPubkey); err != nil {
			t.Fatalf("签名验证失败: %v", err)
		}
		t.Log("✓ 2-of-3 签名（{1,3}）验证通过")
	})

	// ============================================================
	// 场景 C：恶意 —— 用 {1,2} 的签名去验包含参与者 3 的公钥
	// 这是 CoSi 协议的特性：必须与签名时的密钥集一致
	// ============================================================
	t.Run("wrong_public_key_rejected", func(t *testing.T) {
		signerIdx := []int{0, 1}

		var signerPubkeys [][]byte
		for _, i := range signerIdx {
			signerPubkeys = append(signerPubkeys, pubkeys[i])
		}
		globalPubkey := CombineKeys(signerPubkeys)

		nonces := make([]kyber.Scalar, 2)
		commits := make([][]byte, 2)
		for j, i := range signerIdx {
			nonces[j], commits[j] = GetNonce(privkeys[i], message, 0)
		}
		globalR := CombineKeys(commits)

		var partialSigs [][]byte
		for j, i := range signerIdx {
			sig := SignWithPrivkey(message, privkeys[i], globalPubkey, nonces[j], globalR)
			partialSigs = append(partialSigs, sig)
		}
		sig := CombineSig(globalR, partialSigs)

		// 用包含参与者 3 的全局公钥去验证 → 必须拒绝
		wrongPubkey := CombineKeys(pubkeys) // A1+A2+A3
		if err := VerifyCombined(sig, message, wrongPubkey); err == nil {
			t.Error("用错误的公钥（含参与者 3）验证应该失败")
		} else {
			t.Logf("✓ 错误公钥被正确拒绝: %v", err)
		}
	})
}
