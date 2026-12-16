package hash.sha

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.generators.MGF1BytesGenerator
import org.bouncycastle.crypto.params.MGFParameters
import org.codeberg.leonardobasso.sphincsplus.hash.HashInterface
import org.codeberg.leonardobasso.sphincsplus.utils.classes.Address
import org.codeberg.leonardobasso.sphincsplus.utils.classes.PublicKey
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.experimental.xor

/**
 * Implementation of SHA-256 robust using the parameters specified in Sphincs+ v3 pp 7.2.2.
 *
 * @param n the security parameter in bytes
 * @param height the height of the hypertree.
 * @param layers the number of layers in the hypertree.
 * @param k the number of trees in FORS
 * @param a t = 2^a is the number of elements per private key set, number of leaves per hash tree and upper bound on the index values.
 */
@OptIn(ExperimentalUnsignedTypes::class)
class Sha2r(
    val n: Int,
    val height: Int,
    val layers: Int,
    val k: Int,
    val a: Int,
) : HashInterface {
    private val isSha512 = n != 16
    private val algo = if (isSha512) "512" else "256"

    private val md = MessageDigest.getInstance("SHA-256")
    private val mdX = if (isSha512) MessageDigest.getInstance("SHA-512")
    else md

    private val mac = Mac.getInstance("HmacSHA$algo")

    private val mgf64 = MGF1BytesGenerator(if (isSha512) SHA512Digest() else SHA256Digest())
    private val mgfX = if (isSha512) MGF1BytesGenerator(SHA512Digest()) else mgf64

    private val m = ((k * a + 7) / 8) + ((height - height / layers + 7) / 8) + ((height / layers + 7) / 8)

    /**
     * BlockPad(PK.seed) = PK.seed||toByte(0,bl−n).
     * where bl = 64 for SHA2-256 and bl = 128 for SHA2-512. Sphincs v3 pp 7.7.2
     */
    private val pad64 = ByteArray(64 - n)
    private val padX = if (isSha512) ByteArray(128 - n) else pad64

    /**
     * Generates a mask from the Public Key's seed and the address
     * @param PKSeed the public key's seed
     * @param comp the compressed address
     * @param size the mask size, it should be the same size of the message you want to mask
     *
     * @return the mask
     */
    private fun generateMask(PKSeed: UByteArray, comp: UByteArray, size: Int, mgf: MGF1BytesGenerator): ByteArray {
        val mask = ByteArray(size)

        mgf.init(MGFParameters((PKSeed + comp).toByteArray()))
        mgf.generateBytes(mask, 0, size)
        return mask

    }

    /**
     * Given a message and a mask of the same size, the messahe het masked
     *
     * @param message the message to mask
     * @param mask the mask
     *
     * @return the masked message
     */
    private fun maskMessage(message: UByteArray, mask: ByteArray): ByteArray {
        require(message.size == mask.size) { "Message and Mask should have the same size" }
        return ByteArray(message.size) { i -> message[i].toByte() xor mask[i] }
    }

    /**
     * Generates a mask from a Public Key's seed and an Address, then masks the message
     *
     * @param message the message to mask
     * @param PKSeed the public key's seed
     * @param comp the compressed address
     *
     * @return the masked message
     */
    private fun maskMessage(message: UByteArray, PKSeed: UByteArray, comp: UByteArray, mgf: MGF1BytesGenerator): ByteArray {
        val mask = ByteArray(message.size)

        mgf.init(MGFParameters((PKSeed + comp).toByteArray()))
        mgf.generateBytes(mask, 0, message.size)

        return ByteArray(message.size) { i -> message[i].toByte() xor mask[i] }

    }

    override fun hashF(
        PKSeed: UByteArray, address: Address, msg: UByteArray
    ): UByteArray {

        md.reset()

        val comp = address.compress()

        md.update(PKSeed)
        md.update(pad64)
        md.update(comp)
        md.update(maskMessage(msg, PKSeed, comp, mgf64))

        return md.digest().copyOf(n).toUByteArray()
    }

    override fun hashPRF(SKSeed: UByteArray, PKSeed: UByteArray, address: Address): UByteArray {
        md.reset()

        md.update(PKSeed)
        md.update(pad64)
        md.update(address.compress())
        md.update(SKSeed)

        return md.digest().copyOf(n).toUByteArray()

    }

    override fun hashTl(
        PKSeed: UByteArray, address: Address, msg: Array<UByteArray>
    ): UByteArray {
        val blockSize = msg[0].size
        val totalSize = msg.size * blockSize
        val comp = address.compress()
        val mask = generateMask(PKSeed, comp, totalSize, mgfX)

        mdX.reset()
        mdX.update(PKSeed)
        mdX.update(padX)
        mdX.update(comp)

        for (i in msg.indices) {
            val offset = i * blockSize
            val currentBlock = msg[i]
            val maskedBlock = ByteArray(blockSize) { j ->
                currentBlock[j].toByte() xor mask[offset + j]
            }
            mdX.update(maskedBlock)
        }

        return mdX.digest().copyOf(n).toUByteArray()
    }


    override fun hashH(
        PKSeed: UByteArray, address: Address, msg: UByteArray
    ): UByteArray {
        mdX.reset()

        val comp = address.compress()

        mdX.update(PKSeed)
        mdX.update(padX)
        mdX.update(comp)
        mdX.update(maskMessage(msg, PKSeed, comp, mgfX))

        return mdX.digest().copyOf(n).toUByteArray()

    }

    override fun hashPrfMsg(
        PkPrf: UByteArray, opt: UByteArray, msg: UByteArray
    ): UByteArray {
        mac.reset()
        val secretKey = SecretKeySpec(PkPrf.asByteArray(), "HmacSHA$algo")

        mac.init(secretKey)
        mac.update(opt)
        mac.update(msg)

        return mac.doFinal().copyOf(n).toUByteArray()
    }

    override fun hashHMsg(
        r: UByteArray, publicKey: PublicKey, message: UByteArray
    ): UByteArray {
        mdX.reset()

        mdX.update(r)
        mdX.update(publicKey.seed)
        mdX.update(publicKey.root)
        mdX.update(message)

        val out = ByteArray(m)

        mgf64.init(MGFParameters(r.asByteArray() + publicKey.seed.asByteArray() + mdX.digest()))
        mgf64.generateBytes(out, 0, m)

        return out.toUByteArray()

    }
}
