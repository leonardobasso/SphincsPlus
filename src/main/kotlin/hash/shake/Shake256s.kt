package hash.shake

import org.bouncycastle.crypto.digests.SHAKEDigest
import org.codeberg.leonardobasso.sphincsplus.hash.HashInterface
import org.codeberg.leonardobasso.sphincsplus.utils.classes.Address
import org.codeberg.leonardobasso.sphincsplus.utils.classes.PublicKey
import java.security.MessageDigest


@OptIn(ExperimentalUnsignedTypes::class)
class Shake256s(
    val n: Int,
    val height: Int,
    val layers: Int,
    val k: Int,
    val a: Int,
) : HashInterface {

    private val md = MessageDigest.getInstance("SHAKE256")
    private val varMd = SHAKEDigest(256)
    private val m = ((k * a + 7) / 8) + ((height - height / layers + 7) / 8) + ((height / layers + 7) / 8)



    override fun hashF(
        PKSeed: UByteArray, address: Address, msg: UByteArray
    ): UByteArray {
        md.reset()

        md.update(PKSeed.asByteArray(), 0, PKSeed.size)
        md.update(address.address.asByteArray(), 0, address.size)
        md.update(msg.asByteArray(), 0, msg.size)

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
        md.reset()

        md.update(PKSeed.asByteArray(), 0, PKSeed.size)
        md.update(address.address.asByteArray(), 0, address.size)
        msg.forEach { m -> md.update(m.asByteArray(), 0, m.size) }

        return md.digest().copyOf(n).toUByteArray()


    }

    override fun hashH(
        PKSeed: UByteArray, address: Address, msg: UByteArray
    ): UByteArray {
        md.reset()

        md.update(PKSeed.asByteArray(), 0, PKSeed.size)
        md.update(address.address.asByteArray(), 0, address.size)
        md.update(msg.asByteArray(), 0, msg.size)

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
