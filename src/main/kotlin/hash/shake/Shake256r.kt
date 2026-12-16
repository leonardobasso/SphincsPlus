package hash.shake

import org.bouncycastle.crypto.digests.SHAKEDigest
import org.codeberg.leonardobasso.sphincsplus.hash.HashInterface
import org.codeberg.leonardobasso.sphincsplus.utils.classes.Address
import org.codeberg.leonardobasso.sphincsplus.utils.classes.PublicKey
import java.security.MessageDigest
import kotlin.experimental.xor

@OptIn(ExperimentalUnsignedTypes::class)
class Shake256r(
    val n: Int,
    val height: Int,
    val layers: Int,
    val k: Int,
    val a: Int,
) : HashInterface {

    private val md = MessageDigest.getInstance("SHAKE256")
    private val varMd = SHAKEDigest(256)
    private val m = ((k * a + 7) / 8) + ((height - height / layers + 7) / 8) + ((height / layers + 7) / 8)

    /**
     * Generates a mask from the Public Key's seed and the address
     * @param PKSeed the public key's seed
     * @param address the address
     * @param size the mask size, it should be the same size of the message you want to mask
     *
     * @return the mask
     */
    private fun generateMask(PKSeed: UByteArray, address: Address, size: Int): ByteArray {
        val mask = ByteArray(size)

        varMd.reset()
        varMd.update(PKSeed.asByteArray(), 0, PKSeed.size)
        varMd.update(address.address.asByteArray(), 0, address.size)

        varMd.doFinal(mask, 0, mask.size)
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
        require(message.size == mask.size) {"Message and Mask should have the same size"}
        return ByteArray(message.size) { i -> message[i].toByte() xor mask[i] }
    }

    /**
     * Generates a mask from a Public Key's seed and an Address, then masks the message
     *
     * @param message the message to mask
     * @param PKSeed the public key's seed
     * @param address the address
     *
     * @return the masked message
     */
    private fun maskMessage(message: UByteArray, PKSeed: UByteArray, address: Address): ByteArray {
        val mask = if (message.size <= 64) {
            md.reset()
            md.update(PKSeed.asByteArray())
            md.update(address.address.asByteArray())
            md.digest()
        } else {
            generateMask(PKSeed, address, message.size)
        }

        return ByteArray(message.size) { i -> message[i].toByte() xor mask[i] }

    }


    override fun hashF(
        PKSeed: UByteArray, address: Address, msg: UByteArray
    ): UByteArray {
        md.reset()

        md.update(PKSeed.asByteArray(), 0, PKSeed.size)
        md.update(address.address.asByteArray(), 0, address.size)
        md.update(maskMessage(msg, PKSeed, address), 0, msg.size)

        return md.digest().copyOf(n).toUByteArray()
    }

    override fun hashPRF(SKSeed: UByteArray, PKSeed: UByteArray, address: Address): UByteArray {
        md.reset()

        md.update(PKSeed.asByteArray(), 0, PKSeed.size)
        md.update(address.address.asByteArray(), 0, address.size)
        md.update(SKSeed.asByteArray(), 0, SKSeed.size)

        return md.digest().copyOf(n).toUByteArray()

    }
    override fun hashTl(
        PKSeed: UByteArray, address: Address, msg: Array<UByteArray>
    ): UByteArray {
        val blockSize = msg[0].size
        val totalSize = msg.size * blockSize

        val mask = generateMask(PKSeed, address, totalSize)

        md.reset()
        md.update(PKSeed.asByteArray())
        md.update(address.address.asByteArray())

        for (i in msg.indices) {
            val offset = i * blockSize
            val currentBlock = msg[i]
            val maskedBlock = ByteArray(blockSize) { j ->
                currentBlock[j].toByte() xor mask[offset + j]
            }
            md.update(maskedBlock)
        }

        return md.digest().copyOf(n).toUByteArray()
    }

    override fun hashH(
        PKSeed: UByteArray, address: Address, msg: UByteArray
    ): UByteArray {
        md.reset()

        md.update(PKSeed.asByteArray(), 0, PKSeed.size)
        md.update(address.address.asByteArray(), 0, address.size)
        md.update(maskMessage(msg, PKSeed, address), 0, msg.size)

        return md.digest().copyOf(n).toUByteArray()

    }

    override fun hashPrfMsg(
        PkPrf: UByteArray, opt: UByteArray, msg: UByteArray
    ): UByteArray {
        md.reset()

        md.update(PkPrf.asByteArray(), 0, PkPrf.size)
        md.update(opt.asByteArray(), 0, opt.size)
        md.update(msg.asByteArray(), 0, msg.size)

        return md.digest().copyOf(n).toUByteArray()
    }

    override fun hashHMsg(
        r: UByteArray, publicKey: PublicKey, message: UByteArray
    ): UByteArray {
        md.reset()

        md.update(r.asByteArray(), 0, r.size)
        md.update(publicKey.seed.asByteArray(), 0, publicKey.seed.size)
        md.update(publicKey.root.asByteArray(), 0, publicKey.root.size)
        md.update(message.asByteArray(), 0, message.size)

        return md.digest().copyOf(m).toUByteArray()


    }


}
