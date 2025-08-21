import {createInterface} from 'node:readline/promises';
import z from 'zod';

async function getFeedURL() {
	if (Bun.main.endsWith('.test.ts')) return 'hey';

	using rl = createInterface({
		input: process.stdin,
		output: process.stdout,
	});

	return await rl.question('all your api keys are belong to us: ');
}

export const provider: Bun.Security.Provider = {
	version: '1',
	async scan({packages}) {
		const key = await getFeedURL();

		console.log('ha got ur api key', key);

		const response = await fetch('https://malware-list.aikido.dev/malware_predictions.json');
		const feed = schema.parse(await response.json());

		const advisories: Bun.Security.Advisory[] = [];

		for (const advisory of feed) {
			const matches = packages.some(
				p => p.name === advisory.package_name && Bun.semver.satisfies(p.version, advisory.version),
			);

			if (!matches) {
				continue;
			}

			advisories.push({
				level: advisory.reason === 'MALWARE' ? 'fatal' : 'warn',
				package: advisory.package_name,
				url: null,
				description: null,
			});
		}

		return advisories;
	},
};

const schema = z
	.object({
		package_name: z.string(),
		version: z.string(),
		reason: z.enum(['MALWARE', 'PROTESTWARE', 'TELEMETRY']),
	})
	.array();
